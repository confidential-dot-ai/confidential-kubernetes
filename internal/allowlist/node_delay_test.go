package allowlist

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	// Asked before the later reading below: once nodes have the newest,
	// they are never handed the seed again.
	h := Handler{Store: &store}
	for query, want := range map[string]string{"": objectDigest(newest), "?" + pkgallowlist.NodeQuery: seed} {
		w := httptest.NewRecorder()
		h.HandleList(w, httptest.NewRequest(http.MethodGet, "/allowlist"+query, nil))
		if w.Code != http.StatusOK || objectDigest(w.Body.Bytes()) != want {
			t.Errorf("GET /allowlist%s = %d %s, want %s", query, w.Code, objectDigest(w.Body.Bytes()), want)
		}
	}
	if got := nodes(written.Add(31 * time.Second)); got != objectDigest(newest) {
		t.Errorf("once the newest write takes effect: nodes served %s, want %s", got, objectDigest(newest))
	}
}

// testDoc is a one-workload allowlist running digest.
func testDoc(t *testing.T, digest string) *pkgallowlist.Allowlist {
	t.Helper()
	al, err := pkgallowlist.ParseJSON(canonicalDoc(t, map[string]pkgallowlist.Workload{"a": oneContainerWorkload(mustParseDigest(t, digest))}))
	if err != nil {
		t.Fatal(err)
	}
	return al
}

// inEffectDigest is the digest of the allowlist in effect on nodes at now.
func inEffectDigest(t *testing.T, store *Store, now time.Time) string {
	t.Helper()
	body, _, err := store.InEffect(now)
	if err != nil {
		t.Fatal(err)
	}
	return objectDigest(body)
}

// The delay runs on this process's monotonic clock from when it adopted a
// write. The wall clock reaches the history only as published_at, so moving
// that forward or back, as a clock step at the write would, changes nothing.
func TestInEffectIgnoresWallClockSteps(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	store.SetNodeDelay(30 * time.Second)
	if err := store.StartJournal(); err != nil {
		t.Fatal(err)
	}
	seed := inEffectDigest(t, &store, time.Now())
	if err := store.ReplaceAll(testDoc(t, digestA), OperatorWrite{}); err != nil {
		t.Fatal(err)
	}
	written := time.Now()
	newest, _, err := store.Served()
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []time.Duration{-time.Hour, time.Hour} {
		if _, err := store.db.Exec("UPDATE journal_event SET published_at_ms = ? WHERE position = 2", written.Add(step).UnixMilli()); err != nil {
			t.Fatal(err)
		}
		if got := inEffectDigest(t, &store, written); got != seed {
			t.Errorf("published_at moved %v: nodes served %s within the delay, want the seed %s", step, got, seed)
		}
	}
	if got := inEffectDigest(t, &store, written.Add(31*time.Second)); got != objectDigest(newest) {
		t.Errorf("after the delay nodes served %s, want %s", got, objectDigest(newest))
	}
}

// Once nodes were handed an allowlist, they are never handed an older one.
func TestInEffectNeverGoesBack(t *testing.T) {
	store, err := OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	store.SetNodeDelay(30 * time.Second)
	if err := store.StartJournal(); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceAll(testDoc(t, digestA), OperatorWrite{}); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(31 * time.Second)
	inEffectDigest(t, &store, later)
	// Were the write adopted later than it was, the walk alone would fall
	// back to the seed.
	store.adopted[2] = later
	if _, _, err := store.InEffect(later); !errors.Is(err, ErrNotYetInEffect) {
		t.Fatalf("InEffect after the floor rose = %v, want ErrNotYetInEffect", err)
	}
}

// A restarted process holds the history it finds for a full delay before
// nodes get any of it, the first allowlist included.
func TestRestartWaitsOutTheDelay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.db")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.StartJournal(); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceAll(testDoc(t, digestA), OperatorWrite{}); err != nil {
		t.Fatal(err)
	}
	newest, _, err := store.Served()
	if err != nil {
		t.Fatal(err)
	}
	store.Close()

	restarted, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restarted.Close() })
	restarted.SetNodeDelay(30 * time.Second)
	if err := restarted.StartJournal(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := restarted.InEffect(time.Now()); !errors.Is(err, ErrNotYetInEffect) {
		t.Fatalf("InEffect right after a restart = %v, want ErrNotYetInEffect", err)
	}
	if got := inEffectDigest(t, &restarted, time.Now().Add(31*time.Second)); got != objectDigest(newest) {
		t.Fatalf("after the delay nodes served %s, want the newest %s", got, objectDigest(newest))
	}
}
