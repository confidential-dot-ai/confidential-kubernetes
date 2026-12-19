package secrets

import (
	"fmt"
	"testing"

	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// fakeAllowlistStore serves the document that grants workload, at a version
// and a generation the test moves on their own.
type fakeAllowlistStore struct {
	version  string
	gen      uint64
	workload string
	loadErr  error
	loads    int
}

func (f *fakeAllowlistStore) Generation() uint64 { return f.gen }

func (f *fakeAllowlistStore) LoadAll() (*pkgallowlist.Allowlist, string, error) {
	f.loads++
	if f.loadErr != nil {
		return nil, "", f.loadErr
	}
	al := &pkgallowlist.Allowlist{Schema: pkgallowlist.Schema}
	if f.workload != "" {
		al.Workloads = map[string]pkgallowlist.Workload{f.workload: {}}
	}
	return al, f.version, nil
}

// The document is loaded once and reused while the generation holds still:
// LoadAll is a full scan plus a JSON unmarshal per entry, and every request
// needs the whole document.
func TestCachedPolicyReusesWhileGenerationHolds(t *testing.T) {
	t.Parallel()
	store := &fakeAllowlistStore{version: "7"}
	p := NewCachedPolicy(store)

	first, err := p.Allowlist()
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		again, err := p.Allowlist()
		if err != nil {
			t.Fatal(err)
		}
		if again != first {
			t.Fatal("a cached document was rebuilt while the generation held")
		}
	}
	if store.loads != 1 {
		t.Fatalf("LoadAll called %d times, want 1", store.loads)
	}
}

// A write moves the generation, and the next request sees the new document.
func TestCachedPolicyReloadsOnAWrite(t *testing.T) {
	t.Parallel()
	store := &fakeAllowlistStore{version: "7", workload: "a"}
	p := NewCachedPolicy(store)

	first, _ := p.Allowlist()
	store.version, store.gen, store.workload = "8", 1, "b"
	second, err := p.Allowlist()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := second.Workloads["b"]; second == first || !ok {
		t.Fatal("a write did not reload the document")
	}
	if store.loads != 2 {
		t.Fatalf("LoadAll called %d times, want 2", store.loads)
	}
}

// A replica that settles a fork serves the kept branch's document at the
// version it served the dropped one at: the version came back, the document
// did not.
func TestCachedPolicyReloadsADocumentAtAVersionServedBefore(t *testing.T) {
	t.Parallel()
	store := &fakeAllowlistStore{version: "8", workload: "dropped"}
	p := NewCachedPolicy(store)
	if _, err := p.Allowlist(); err != nil {
		t.Fatal(err)
	}
	// Back to the entry both branches share, then on to the kept branch, with
	// no request in between.
	store.version, store.gen, store.workload = "4", 1, "shared"
	store.version, store.gen, store.workload = "8", 2, "kept"
	al, err := p.Allowlist()
	if err != nil {
		t.Fatal(err)
	}
	_, dropped := al.Workloads["dropped"]
	if _, kept := al.Workloads["kept"]; dropped || !kept {
		t.Fatalf("the dropped branch's document is still served: %v", al.Workloads)
	}
}

func TestCachedPolicyPropagatesErrors(t *testing.T) {
	t.Parallel()
	p := NewCachedPolicy(&fakeAllowlistStore{version: "1", loadErr: fmt.Errorf("boom")})
	if _, err := p.Allowlist(); err == nil {
		t.Fatal("a load error was swallowed")
	}
}
