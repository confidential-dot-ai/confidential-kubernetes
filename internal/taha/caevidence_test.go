package taha

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
)

// A replica serves evidence that binds its mesh CA key, its cluster and the
// time it was taken, and takes it again once it is published.RenewInterval old.
func TestCAEvidenceBindsTheMeshCAKey(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	n := s.node(0)
	s.waitFor("mesh CA evidence", func() bool { return n.CAEvidence() != nil })

	rec := httptest.NewRecorder()
	n.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, CAEvidencePath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", CAEvidencePath, rec.Code)
	}
	var e published.CAEvidence
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	ca := n.cfg.Mesh.Current().CA.Key.Public()
	state := n.State()
	head := published.HeadRef{Seq: state.Head.Seq, Hash: state.Head.Hash}
	if e.Cluster != "lane" || e.CACert != string(n.cfg.Mesh.Current().CertPEM) || e.Genesis != state.Genesis || e.Head != head {
		t.Fatalf("evidence names cluster %q, CA %q, genesis %s, head %+v; want lane, the mesh CA and the replica's chain", e.Cluster, e.CACert, e.Genesis, e.Head)
	}
	want, err := published.ReportData("lane", ca, e.Genesis, e.Head, e.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	pins := armtls.Pins(n.State().Pins().Policy())
	if err := verifyFakeEvidence(t.Context(), pins, e.Evidence, want); err != nil {
		t.Fatalf("evidence does not bind the mesh CA key at issued_at: %v", err)
	}

	// The replica replaces its evidence and never changes it in place.
	n.mu.Lock()
	aged := *n.caEvidence
	aged.IssuedAt = time.Now().Add(-published.RenewInterval).Unix()
	stale := aged.IssuedAt
	n.caEvidence = &aged
	n.mu.Unlock()
	s.waitFor("fresh mesh CA evidence", func() bool { return n.CAEvidence().IssuedAt > stale })

	// A new head is attested again.
	s.write(0)
	s.waitFor("evidence of the new head", func() bool { return n.CAEvidence().Head.Seq > head.Seq })
}

// fakeEvidence is test evidence of a guest of the build measured
// measurement over reportData.
func fakeEvidence(measurement string, reportData []byte) []byte {
	data, _ := json.Marshal(struct {
		Measurement string `json:"measurement"`
		ReportData  []byte `json:"report_data"`
	}{measurement, reportData})
	return data
}

func verifyFakeEvidence(_ context.Context, pins armtls.Pins, evidence, reportData []byte) error {
	var e struct {
		Measurement string `json:"measurement"`
		ReportData  []byte `json:"report_data"`
	}
	if err := json.Unmarshal(evidence, &e); err != nil {
		return err
	}
	if !slices.ContainsFunc(pins.Images, func(p remote.ImagePin) bool { return hex.EncodeToString(p.Digest) == e.Measurement }) {
		return errors.New("the evidence is of a build the pins do not name")
	}
	if !bytes.Equal(e.ReportData, reportData) {
		return errors.New("the evidence binds other report data")
	}
	return nil
}
