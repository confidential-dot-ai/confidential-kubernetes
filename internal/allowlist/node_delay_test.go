package allowlist

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// A write takes effect on nodes the node delay after it is written, one
// replaced before then never does, and the first allowlist takes effect at
// once. Everyone else reads the newest.
func TestInEffectWaitsOutTheDelay(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	store.SetNodeDelay(30 * time.Second)
	doc := func(digest string) *pkgallowlist.Allowlist {
		al, err := pkgallowlist.ParseJSON(canonicalDoc(t, map[string]pkgallowlist.Workload{"a": oneContainerWorkload(mustParseDigest(t, digest))}))
		if err != nil {
			t.Fatal(err)
		}
		return al
	}
	nodes := func(now time.Time) string {
		t.Helper()
		body, _, err := store.InEffect(now)
		if err != nil {
			t.Fatal(err)
		}
		return objectDigest(body)
	}

	if err := store.StartJournal(); err != nil {
		t.Fatal(err)
	}
	seed := nodes(time.Now())
	for _, digest := range []string{digestA, digestB} {
		if err := store.ReplaceAll(doc(digest), OperatorWrite{}); err != nil {
			t.Fatal(err)
		}
	}
	written := time.Now()
	newest, _, err := store.Served()
	if err != nil {
		t.Fatal(err)
	}

	if got := nodes(written); got != seed {
		t.Errorf("before the newest write takes effect: nodes served %s, want the seed %s", got, seed)
	}
	if got := nodes(written.Add(31 * time.Second)); got != objectDigest(newest) {
		t.Errorf("once the newest write takes effect: nodes served %s, want %s", got, objectDigest(newest))
	}

	h := Handler{Store: &store}
	for query, want := range map[string]string{"": objectDigest(newest), "?" + pkgallowlist.NodeQuery: seed} {
		w := httptest.NewRecorder()
		h.HandleList(w, httptest.NewRequest(http.MethodGet, "/allowlist"+query, nil))
		if w.Code != http.StatusOK || objectDigest(w.Body.Bytes()) != want {
			t.Errorf("GET /allowlist%s = %d %s, want %s", query, w.Code, objectDigest(w.Body.Bytes()), want)
		}
	}
}

// A replica set's write that names another version reaches nodes at that
// version even when the document is the one already served; a plain rewrite
// of the same document adds no history.
func TestAVersionedRewriteOfTheSameDocumentReachesNodes(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err := store.StartJournal(); err != nil {
		t.Fatal(err)
	}
	al, err := pkgallowlist.ParseJSON(canonicalDoc(t, map[string]pkgallowlist.Workload{"a": oneContainerWorkload(mustParseDigest(t, digestA))}))
	if err != nil {
		t.Fatal(err)
	}
	nodeVersion := func() string {
		t.Helper()
		_, version, err := store.InEffect(time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return version
	}
	events := func() int {
		t.Helper()
		h, err := store.History()
		if err != nil {
			t.Fatal(err)
		}
		return len(h.Entries)
	}
	if err := store.ReplaceAll(al, OperatorWrite{SetVersion: "8"}); err != nil {
		t.Fatal(err)
	}
	if got := nodeVersion(); got != "8" {
		t.Fatalf("nodes served version %s, want 8", got)
	}
	at8 := events()
	if err := store.ReplaceAll(al, OperatorWrite{SetVersion: "10"}); err != nil {
		t.Fatal(err)
	}
	if got := nodeVersion(); got != "10" {
		t.Fatalf("after the same document at version 10, nodes served version %s", got)
	}
	at10 := events()
	if at10 != at8+1 {
		t.Fatalf("history grew from %d to %d entries, want one more", at8, at10)
	}
	if err := store.ReplaceAll(al, OperatorWrite{}); err != nil {
		t.Fatal(err)
	}
	if got := events(); got != at10 {
		t.Fatalf("a plain rewrite grew the history to %d entries", got)
	}
	// A resolved fork can take the chain back to a lower version.
	if err := store.ReplaceAll(al, OperatorWrite{SetVersion: "4"}); err != nil {
		t.Fatal(err)
	}
	if got := nodeVersion(); got != "4" {
		t.Fatalf("after the same document at version 4, nodes served version %s", got)
	}
}

// A write of the served document at another version does not put off the
// document's effect on nodes: the delay runs from its first entry.
func TestAVersionOnlyEntryKeepsTheDocumentsDeadline(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	store.SetNodeDelay(30 * time.Second)
	if err := store.StartJournal(); err != nil {
		t.Fatal(err)
	}
	al, err := pkgallowlist.ParseJSON(canonicalDoc(t, map[string]pkgallowlist.Workload{"a": oneContainerWorkload(mustParseDigest(t, digestA))}))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceAll(al, OperatorWrite{SetVersion: "8"}); err != nil {
		t.Fatal(err)
	}
	// Backdate the change by 25 seconds, then write it again at version 10.
	if _, err := store.db.Exec("UPDATE journal_event SET published_at_ms = published_at_ms - 25000 WHERE version = '8'"); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceAll(al, OperatorWrite{SetVersion: "10"}); err != nil {
		t.Fatal(err)
	}
	want, _ := al.Canonical()
	body, version, err := store.InEffect(time.Now().Add(6 * time.Second))
	if err != nil || version != "10" || objectDigest(body) != objectDigest(want) {
		t.Fatalf("31 seconds after the change, nodes served version %s (%v), not the change at version 10", version, err)
	}
	if body, _, err := store.InEffect(time.Now()); err != nil || objectDigest(body) == objectDigest(want) {
		t.Fatalf("25 seconds after the change, nodes were served it already (%v)", err)
	}
}
