package steps

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// stubBackend is a backend whose functions are the given shell source.
func stubBackend(t *testing.T, functions string) (backend, string) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "backend.sh")
	if err := os.WriteFile(script, []byte(functions+"\n\"$@\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return backend{script: script, memo: map[string]string{}}, dir
}

// The open read and the attested one disagree, so a test sees which was used.
const twoReads = `
served_allowlist() { echo '{"schema":"s","workloads":{"open":{"containers":[{"digest":"sha256:aa"}]}}}'; }
attested_allowlist() { echo '{"schema":"s","workloads":{"pinned-1":{"containers":[{"digest":"sha256:aa","image":"pinned"}]},"kept":{"containers":[]}}}'; }
image_ref() { echo "registry.test/$1"; }
image_digest() { echo sha256:aa; }
allowlist_delete() { echo "$1" >>"$(dirname "$0")/deleted"; }
allowlist_get() { printf '200 1 tag\n{}\n'; }
write_token() { echo token; }
ta_request() { cp "$3" "$(dirname "$0")/sent.json"; echo 204; }
`

func workloadNames(t *testing.T, document []byte) string {
	t.Helper()
	var doc struct {
		Workloads map[string]json.RawMessage `json:"workloads"`
	}
	if err := json.Unmarshal(document, &doc); err != nil {
		t.Fatalf("%v: %s", err, document)
	}
	names := make([]string, 0, len(doc.Workloads))
	for name := range doc.Workloads {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, " ")
}

// What the operator's key signs starts from the attested read, never the open one.
func TestSignedWritesStartFromTheAttestedRead(t *testing.T) {
	newWorld := func(t *testing.T) (*world, context.Context, string) {
		be, dir := stubBackend(t, twoReads)
		w := &world{be: be, namespace: "conf-1", written: map[string]bool{}, removed: map[string]json.RawMessage{}}
		return w, context.WithValue(t.Context(), worldKey{}, w), dir
	}
	t.Run("a document write", func(t *testing.T) {
		w, _, _ := newWorld(t)
		wr, err := w.documentWrite("fixture", json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := workloadNames(t, wr.body); got != "fixture kept pinned-1" {
			t.Fatalf("the document to sign holds %q", got)
		}
	})
	t.Run("an entry the operator removes", func(t *testing.T) {
		w, ctx, dir := newWorld(t)
		if err := operatorRemoves(ctx, "removes", "pinned"); err != nil {
			t.Fatal(err)
		}
		if kept := string(w.removed["pinned-1"]); !strings.Contains(kept, `"pinned"`) {
			t.Fatalf("the entry kept for restore is %q", kept)
		}
		sent, err := os.ReadFile(filepath.Join(dir, "sent.json"))
		if err != nil {
			t.Fatal(err)
		}
		if got := workloadNames(t, sent); got != "kept" {
			t.Fatalf("the signed document holds %q", got)
		}
	})
	// A removal the scenario builds on takes effect where the Trust Authority
	// takes no write over its route: through the backend's signed path.
	t.Run("an entry the operator has removed, on a replica set", func(t *testing.T) {
		be, dir := stubBackend(t, twoReads+"ta_request() { return 77; }\n")
		w := &world{be: be, namespace: "conf-1", written: map[string]bool{}, removed: map[string]json.RawMessage{}}
		if err := operatorRemoves(context.WithValue(t.Context(), worldKey{}, w), "has removed", "pinned"); err != nil {
			t.Fatal(err)
		}
		deleted, err := os.ReadFile(filepath.Join(dir, "deleted"))
		if err != nil {
			t.Fatal(err)
		}
		if string(deleted) != "pinned-1\n" || w.removed["pinned-1"] == nil {
			t.Fatalf("deleted %q, kept for restore %v", deleted, w.removed)
		}
	})
	t.Run("entries removed by image", func(t *testing.T) {
		w, ctx, dir := newWorld(t)
		if err := entriesRemoved(ctx, "nginx"); err != nil {
			t.Fatal(err)
		}
		deleted, err := os.ReadFile(filepath.Join(dir, "deleted"))
		if err != nil {
			t.Fatal(err)
		}
		if string(deleted) != "pinned-1\n" || len(w.removed) != 1 || w.removed["pinned-1"] == nil {
			t.Fatalf("deleted %q, kept for restore %v", deleted, w.removed)
		}
	})
}

// remote.sh makes the attested read through the CLI under the front door's pins.
func TestAttestedAllowlist(t *testing.T) {
	remote := shellFunc(t, "remote.sh", "attested_allowlist")
	for _, tc := range []struct {
		name, fn, pins, want string
		status               int
	}{
		{"the default is the served read", shellFunc(t, "common.sh", "attested_allowlist"), "abc", "open\n", 0},
		{"remote.sh reads under the pins", remote, "abc", "pinned\n", 0},
		{"remote.sh answers nothing the pins refuse", remote, "other", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := `set -u
C8S_ALLOWLIST_URL=https://door.test:8443
measurement_args=(--measurements ` + tc.pins + `)
served_allowlist() { echo open; }
c8s() {
    [ "$*" = "allowlist export --url https://door.test:8443 --measurements abc" ] || return 1
    echo pinned
}
` + tc.fn + "\nattested_allowlist"
			out, status := runShell(t, t.TempDir(), script)
			if out != tc.want || status != tc.status {
				t.Fatalf("answered %q with status %d, want %q with %d", out, status, tc.want, tc.status)
			}
		})
	}
}

// remote.sh decides what to add and what to delete from the attested read.
func TestRemoteSetupAndTeardownReadUnderThePins(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("no jq")
	}
	const stubs = `set -u
written=written
image_ref() { echo registry.test/nginx; }
image_digest() { echo sha256:aaaaaaaaaaaabbbb; }
collector_remove() { :; }
seconds() { echo 0; }
allowlist_node_delay() { echo 0s; }
pull_interval() { echo 0s; }
al() { echo "$*" >>al-calls; echo "added nginx-aaaaaaaaaaaa"; }
`
	t.Run("setup refuses a cluster whose entry the open read hides", func(t *testing.T) {
		dir := t.TempDir()
		out, status := runShell(t, dir, stubs+`teardown_backend() { :; }
served_allowlist() { echo '{"workloads":{}}'; }
attested_allowlist() { echo '{"workloads":{"nginx-aaaaaaaaaaaa":{}}}'; }
`+shellFunc(t, "remote.sh", "setup")+"\nsetup")
		if _, err := os.Stat(filepath.Join(dir, "al-calls")); status != 1 || err == nil || !strings.Contains(out, "already names") {
			t.Fatalf("status %d, added an entry: %v\n%s", status, err == nil, out)
		}
	})
	t.Run("teardown deletes its entries the open read hides", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "written"), []byte("mine-1\nmine-2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, status := runShell(t, dir, stubs+`served_allowlist() { echo '{"workloads":{}}'; }
attested_allowlist() { echo '{"workloads":{"mine-1":{},"other":{}}}'; }
`+shellFunc(t, "remote.sh", "teardown_backend")+"\nteardown_backend")
		calls, _ := os.ReadFile(filepath.Join(dir, "al-calls"))
		if status != 0 || string(calls) != "delete mine-1\n" {
			t.Fatalf("status %d, deleted %q\n%s", status, calls, out)
		}
	})
}
