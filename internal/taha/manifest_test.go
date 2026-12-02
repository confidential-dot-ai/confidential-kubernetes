package taha

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

func getManifest(t *testing.T, n *node) (int, Manifest) {
	t.Helper()
	rec := httptest.NewRecorder()
	n.Handler(func(*http.Request, []byte, []*ecdsa.PublicKey) error { return nil }).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ManifestPath, nil))
	var m Manifest
	if rec.Code == http.StatusOK {
		if err := cdschain.DecodeStrict(rec.Body.Bytes(), &m); err != nil {
			t.Fatalf("GET %s: %v: %s", ManifestPath, err, rec.Body)
		}
	}
	return rec.Code, m
}

// GET /ha/manifest serves the newest policy entry, not a later operator
// entry, and 404 before one or without policy keys.
func TestManifestServesNewestPolicyEntry(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrapPolicy()
	policyKey := s.policy
	n := s.node(0)
	if code, _ := getManifest(t, n); code != http.StatusNotFound {
		t.Fatalf("GET %s before a policy entry = %d, want 404", ManifestPath, code)
	}
	allowlist, _ := json.Marshal(cdschain.Policy{Allowlist: json.RawMessage(`{"schema":"c8s.allowlist/v1","workloads":{}}`)})
	e, err := n.State().SignPolicy(policyKey, cdschain.TypePolicy, allowlist)
	if err != nil {
		t.Fatal(err)
	}
	head, done, err := n.Submit(context.Background(), e)
	if err != nil || !done {
		t.Fatalf("submit the policy entry: done=%v %v", done, err)
	}
	s.write(0)
	code, m := getManifest(t, n)
	if code != http.StatusOK || m.V != 1 || m.Seq != head.Seq || m.Entry.Hash() != head.Hash {
		t.Errorf("GET %s = %d %+v, want entry %d (%s)", ManifestPath, code, m, head.Seq, head.Hash)
	}

	legacy := newSet(t, 1)
	legacy.bootstrap()
	legacy.write(0)
	if code, _ := getManifest(t, legacy.node(0)); code != http.StatusNotFound {
		t.Errorf("GET %s on a chain without policy keys = %d, want 404", ManifestPath, code)
	}
}
