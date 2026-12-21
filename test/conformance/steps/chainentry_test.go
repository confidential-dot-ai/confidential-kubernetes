package steps

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cucumber/godog"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

// chainStub is a replica set whose chain_entry records its arguments and
// answers with the ANSWER file, head 7.
const chainStub = twoReads + `
chain_entry() {
    echo "$*" >>"$(dirname "$0")/calls"
    case "$1" in
        head) echo "7 abc" ;;
        *) cat "$(dirname "$0")/answer" ;;
    esac
}
allowlist_put() { echo "$1" >>"$(dirname "$0")/put"; }
`

func chainWorld(t *testing.T, stub, answer string) (*world, context.Context, string) {
	t.Helper()
	be, dir := stubBackend(t, stub)
	if err := os.WriteFile(filepath.Join(dir, "answer"), []byte(answer), 0o600); err != nil {
		t.Fatal(err)
	}
	w := &world{be: be, namespace: "conf-1", written: map[string]bool{}, removed: map[string]json.RawMessage{}}
	return w, context.WithValue(t.Context(), worldKey{}, w), dir
}

func calls(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestChainEntryOnATrustAuthorityThatIsNoReplicaSet(t *testing.T) {
	w, ctx, dir := chainWorld(t, twoReads+"chain_entry() { return 77; }\nallowlist_put() { touch \"$(dirname \"$0\")/put\"; }\n", "")
	if err := taIsReplicaSet(ctx); !errors.Is(err, godog.ErrSkip) {
		t.Fatalf("is a replica set: %v", err)
	}
	// The operator's entry is not written over the route instead.
	if err := operatorSubmitsPolicy(ctx, "web", "tenant-app"); !errors.Is(err, godog.ErrSkip) {
		t.Fatalf("operator's entry: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "put")); err == nil || len(w.written) != 0 {
		t.Fatalf("the entry was written: %v", w.written)
	}
}

func TestChainEntryAnswers(t *testing.T) {
	t.Run("a refused entry", func(t *testing.T) {
		w, ctx, dir := chainWorld(t, chainStub, "422 8:abc\nentry 8: empty signature\n")
		if err := callerSubmitsPolicy(ctx, "with no signature", "web", "tenant-app"); err != nil {
			t.Fatal(err)
		}
		if got := calls(t, dir); len(got) != 1 || !strings.HasPrefix(got[0], "submit policy unsigned ") {
			t.Fatalf("chain_entry calls %q", got)
		}
		if err := w.entryAnswered(http.StatusUnprocessableEntity, "invalid"); err != nil {
			t.Fatal(err)
		}
		if err := w.entryAnswered(http.StatusConflict, "not next"); err == nil {
			t.Fatal("a 422 passed as a 409")
		}
		if len(w.written) != 0 {
			t.Fatalf("a refused entry is undone: %v", w.written)
		}
	})
	t.Run("an entry wrongly taken is undone", func(t *testing.T) {
		w, ctx, _ := chainWorld(t, chainStub, "200 8:abc\n{\"seq\":8,\"hash\":\"abc\"}\n")
		if err := callerSubmitsPolicy(ctx, "signed with a key that is not an operator key", "web", "tenant-app"); err != nil {
			t.Fatal(err)
		}
		if !w.written[w.writtenName("web")] {
			t.Fatal("the entry the replica set took is not undone")
		}
	})
	t.Run("done names the entry sent", func(t *testing.T) {
		w, _, _ := chainWorld(t, chainStub, "")
		w.chain = chainEntryState{status: 200, entry: "8:abc", answer: []byte(`{"seq":8,"hash":"abc"}`)}
		if err := w.entryAnswered(http.StatusOK, "done"); err != nil {
			t.Fatal(err)
		}
		w.chain.answer = []byte(`{"seq":9,"hash":"abd"}`)
		if err := w.entryAnswered(http.StatusOK, "done"); err == nil {
			t.Fatal("done naming another entry passed")
		}
	})
	t.Run("no entry sent", func(t *testing.T) {
		w, _, _ := chainWorld(t, chainStub, "")
		if err := w.entryAnswered(http.StatusOK, "done"); err == nil {
			t.Fatal("an answer with no entry sent passed")
		}
	})
}

// The manifest served before a routes entry is the one read right before it
// was sent, not the scenario's first read: a manifest an earlier step stored
// is no change the entry made.
func TestChainEntryRouteManifestServedBefore(t *testing.T) {
	stub := twoReads + `
ta_request() { printf '200\n'; cat "$(dirname "$0")/stored"; }
chain_entry() { cat "$(dirname "$0")/answer"; }
`
	// store makes GET /routes answer a manifest at revision.
	store := func(t *testing.T, dir string, revision int) {
		t.Helper()
		env := routes.Envelope{Manifest: mustJSON(map[string]any{"revision": revision}), Token: "t"}
		if err := os.WriteFile(filepath.Join(dir, "stored"), mustJSON(env), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, ctx, dir := chainWorld(t, stub, "422 9:abc\nentry 9: empty signature\n")
	store(t, dir, 1)
	if _, err := w.readRoutes(); err != nil { // the scenario's first read
		t.Fatal(err)
	}
	store(t, dir, 2) // "the operator has written a route manifest"
	if err := taServesEarlierManifest(ctx); err == nil {
		t.Fatal("passed with no routes entry sent")
	}
	if err := callerSubmitsRoutes(ctx, "with no signature"); err != nil {
		t.Fatal(err)
	}
	if err := taServesEarlierManifest(ctx); err != nil {
		t.Fatalf("a refused entry changed the manifest: %v", err)
	}
	store(t, dir, 3) // what an entry the replica set took would do
	if err := taServesEarlierManifest(ctx); err == nil {
		t.Fatal("a manifest the entry changed passed")
	}
}

// The entry that wrote a workload entry is the head after the operator's
// write, and a captured signature or a resubmission names its seq.
func TestChainEntryOfAWrite(t *testing.T) {
	w, ctx, dir := chainWorld(t, chainStub, "200 7:abc\n{\"seq\":7,\"hash\":\"abc\"}\n")
	if err := callerResubmits(ctx, "web"); err == nil {
		t.Fatal("a resubmission of no recorded entry")
	}
	if err := operatorSubmitsPolicy(ctx, "web", "tenant-app"); err != nil {
		t.Fatal(err)
	}
	if err := w.entryAnswered(http.StatusOK, "done"); err != nil {
		t.Fatal(err)
	}
	if err := callerResubmits(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	if err := callerSubmitsCaptured(ctx, "web", "web", "model-server"); err != nil {
		t.Fatal(err)
	}
	got := calls(t, dir)
	if len(got) != 4 || got[1] != "head" || got[2] != "resubmit 7" || !strings.HasPrefix(got[3], "submit policy captured-signature ") || !strings.HasSuffix(got[3], " 7") {
		t.Fatalf("chain_entry calls %q", got)
	}
}

// An entry the replica set wrongly took at the stored revision changes the
// manifest or its token but not the revision, and the scenario's undo still
// restores it.
func TestRestoreRoutesAfterASameRevisionChange(t *testing.T) {
	stub := twoReads + `
ta_request() {
    if [ "$1" = GET ]; then printf '200\n'; cat "$(dirname "$0")/stored"; return; fi
    cp "$3" "$(dirname "$0")/sent.json"; echo 204
}
`
	w, _, dir := chainWorld(t, stub, "")
	store := func(manifest map[string]any, token string) {
		t.Helper()
		env := routes.Envelope{Manifest: mustJSON(manifest), Token: token}
		if err := os.WriteFile(filepath.Join(dir, "stored"), mustJSON(env), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store(map[string]any{"revision": 5, "routes": "before"}, "t")
	before, err := w.readRoutes()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.restoreRoutes(before); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sent.json")); err == nil {
		t.Fatal("restored a manifest nothing changed")
	}
	store(map[string]any{"revision": 5, "routes": "wrongly taken"}, "t")
	if err := w.restoreRoutes(before); err != nil {
		t.Fatal(err)
	}
	sent, err := os.ReadFile(filepath.Join(dir, "sent.json"))
	if err != nil {
		t.Fatal("a same-revision change was left in place")
	}
	if !strings.Contains(string(sent), `"before"`) {
		t.Fatalf("restored %s", sent)
	}
	// The same manifest under another token is another envelope routers judge.
	if err := os.Remove(filepath.Join(dir, "sent.json")); err != nil {
		t.Fatal(err)
	}
	store(map[string]any{"revision": 5, "routes": "before"}, "another token")
	if err := w.restoreRoutes(before); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sent.json")); err != nil {
		t.Fatal("a same-revision token change was left in place")
	}
}
