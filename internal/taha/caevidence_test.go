package taha

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// A replica serves evidence that binds its mesh CA key, its cluster and the
// time it was taken, and takes it again once it is CAEvidenceInterval old.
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
	var e CAEvidence
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	ca := n.cfg.Mesh.Current().CA.Key.Public()
	pem, err := cdschain.PublicKeyPEM(ca)
	if err != nil {
		t.Fatal(err)
	}
	if e.Cluster != "lane" || e.CAKey != pem {
		t.Fatalf("evidence names cluster %q and key %q, want lane and the mesh CA key", e.Cluster, e.CAKey)
	}
	want, err := MeshCAReportData("lane", ca, e.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	pins := armtls.Pins(n.State().Pins().Policy())
	if err := verifyFakeEvidence(t.Context(), pins, e.Evidence, want); err != nil {
		t.Fatalf("evidence does not bind the mesh CA key at issued_at: %v", err)
	}

	n.mu.Lock()
	n.caEvidence.IssuedAt = time.Now().Add(-CAEvidenceInterval).Unix()
	stale := n.caEvidence.IssuedAt
	n.mu.Unlock()
	s.waitFor("fresh mesh CA evidence", func() bool { return n.CAEvidence().IssuedAt > stale })
}

// MeshCAReportData separates cluster, key and time.
func TestMeshCAReportDataSeparatesItsInputs(t *testing.T) {
	a, b := newKey(t).Public(), newKey(t).Public()
	base, _ := MeshCAReportData("lane", a, 100)
	for name, other := range map[string][]byte{
		"cluster": must(MeshCAReportData("lane2", a, 100)),
		"key":     must(MeshCAReportData("lane", b, 100)),
		"time":    must(MeshCAReportData("lane", a, 101)),
	} {
		if string(other) == string(base) {
			t.Errorf("another %s gives the same report data", name)
		}
	}
	if len(base) != 48 {
		t.Errorf("report data is %d bytes, want 48", len(base))
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
