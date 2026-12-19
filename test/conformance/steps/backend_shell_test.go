package steps

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// shellFunc is the definition of a backend function, from its "name() {"
// line to the first line that closes it.
func shellFunc(t *testing.T, file, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "backends", file))
	if err != nil {
		t.Fatal(err)
	}
	var body []string
	for _, line := range strings.Split(string(raw), "\n") {
		if body == nil && !strings.HasPrefix(line, name+"() {") {
			continue
		}
		body = append(body, line)
		if line == "}" {
			return strings.Join(body, "\n")
		}
	}
	t.Fatalf("%s defines no %s()", file, name)
	return ""
}

// runShell runs script under bash in dir, answering its output and status.
func runShell(t *testing.T, dir, script string) (string, int) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	cmd := exec.Command("bash", "-c", script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "UNSUPPORTED=77")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return string(out), exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), 0
}

// routes_put keeps the collector's route, writes nothing after a stored
// manifest it could not read, and reads again after a failed read.
func TestRoutesPut(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("no jq")
	}
	fn := shellFunc(t, "remote.sh", "routes_put") + "\n" + shellFunc(t, "remote.sh", "routes_keep_collector")
	const scenario = `{"revision":2,"hosts":{"app.ns.c8s.test":{"backend":"a"}}}`
	const stored = `{"revision":1,"hosts":{"collector.c8s.test":{"backend":"c"}}}`
	for _, tc := range []struct {
		name string
		// reads are the answers of successive `rt show --raw`: a manifest,
		// "empty", "fail", or "partial" (half a manifest, then a failure).
		reads      []string
		replicaSet bool
		wantStatus int
		wantHosts  []string // nil: nothing written
		wantReads  int      // 0: not checked
	}{
		{name: "not a replica set", wantStatus: 77},
		{name: "keeps the collector's route", replicaSet: true, reads: []string{stored},
			wantHosts: []string{"app.ns.c8s.test", "collector.c8s.test"}},
		{name: "an empty store", replicaSet: true, reads: []string{"empty"},
			wantHosts: []string{"app.ns.c8s.test"}},
		{name: "a read that recovers on its last try", replicaSet: true, reads: []string{"fail", "fail", "fail", "fail", stored}, wantReads: 5,
			wantHosts: []string{"app.ns.c8s.test", "collector.c8s.test"}},
		{name: "a read that never recovers", replicaSet: true, reads: []string{"fail", "fail", "fail", "fail", "fail", "fail"}, wantReads: 5,
			wantStatus: 1},
		{name: "a partial read that never recovers", replicaSet: true, reads: []string{"partial", "partial", "partial", "partial", "partial"}, wantReads: 5,
			wantStatus: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for i, r := range tc.reads {
				if err := os.WriteFile(filepath.Join(dir, "read"+string(rune('0'+i))), []byte(r), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "scenario.json"), []byte(scenario), 0o600); err != nil {
				t.Fatal(err)
			}
			replica := "return 1"
			if tc.replicaSet {
				replica = "return 0"
			}
			script := `set -u
COLLECTOR_HOST=collector.c8s.test C8S_OPERATOR_KEY=key ROUTES_READ_PAUSE=0
echo 0 >reads
ta_replica_set() { ` + replica + `; }
scratch() { pwd; }
# rt show runs in a command substitution, so its count lives in a file.
rt() {
    case "$1" in
    show) local n r; n="$(cat reads)"; echo $((n + 1)) >reads; r="$(cat "read$n")"
        case "$r" in
        empty) echo "no route manifest stored" >&2; return 1 ;;
        fail) echo "quorum lost" >&2; return 1 ;;
        partial) echo "{\"revision\":1,\"hosts\":{"; echo "stream reset" >&2; return 1 ;;
        *) printf '%s\n' "$r" ;;
        esac ;;
    put) cp "$2" put.json ;;
    esac
}
` + fn + `
routes_put scenario.json`
			out, status := runShell(t, dir, script)
			if status != tc.wantStatus {
				t.Fatalf("status %d, want %d:\n%s", status, tc.wantStatus, out)
			}
			if tc.wantReads != 0 {
				reads, err := os.ReadFile(filepath.Join(dir, "reads"))
				if err != nil {
					t.Fatal(err)
				}
				if got := strings.TrimSpace(string(reads)); got != strconv.Itoa(tc.wantReads) {
					t.Fatalf("%s reads, want %d", got, tc.wantReads)
				}
			}
			put, err := os.ReadFile(filepath.Join(dir, "put.json"))
			if tc.wantHosts == nil {
				if err == nil {
					t.Fatalf("wrote %s, want nothing written", put)
				}
				return
			}
			if err != nil {
				t.Fatalf("nothing written:\n%s", out)
			}
			hosts, _ := runShell(t, dir, `jq -r '.hosts | keys[]' put.json`)
			if got := strings.Fields(hosts); strings.Join(got, " ") != strings.Join(tc.wantHosts, " ") {
				t.Fatalf("hosts %v, want %v", got, tc.wantHosts)
			}
		})
	}
}

// chain_entry hands the tool the run's TA, pin, genesis and key; a routes
// entry's manifest keeps the collector's host, and one whose stored manifest
// was not read is not sent.
func TestChainEntry(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("no jq")
	}
	fn := shellFunc(t, "remote.sh", "chain_entry") + "\n" + shellFunc(t, "remote.sh", "routes_keep_collector")
	for _, tc := range []struct {
		name, call, read string
		replicaSet       bool
		wantStatus       int
		wantArgs         string // "" when the tool is not run
		wantHosts        string
	}{
		{name: "not a replica set", call: "head", wantStatus: 77},
		{name: "the head", call: "head", replicaSet: true,
			wantArgs: "head --url https://ta.test:8443 --image-policy-file pin.json --genesis g0 --operator-key key"},
		{name: "a policy entry", call: "submit policy unsigned doc.json", replicaSet: true,
			wantArgs: "submit --url https://ta.test:8443 --image-policy-file pin.json --genesis g0 --operator-key key --type policy --fault unsigned --payload doc.json"},
		{name: "a captured signature", call: "submit policy captured-signature doc.json 7", replicaSet: true,
			wantArgs: "submit --url https://ta.test:8443 --image-policy-file pin.json --genesis g0 --operator-key key --type policy --fault captured-signature --payload doc.json --signature-of 7"},
		{name: "a resubmission", call: "resubmit 7", replicaSet: true,
			wantArgs: "resubmit --url https://ta.test:8443 --image-policy-file pin.json --genesis g0 --operator-key key --seq 7"},
		{name: "a routes entry keeps the collector's host", call: "submit routes payload scenario.json", replicaSet: true,
			read:      `{"revision":1,"hosts":{"collector.c8s.test":{"backend":"c"}}}`,
			wantHosts: "app.ns.c8s.test collector.c8s.test"},
		{name: "a routes entry whose stored manifest was not read", call: "submit routes payload scenario.json", replicaSet: true,
			read: "fail", wantStatus: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range map[string]string{"scenario.json": `{"revision":2,"hosts":{"app.ns.c8s.test":{"backend":"a"}}}`, "read": tc.read} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			replica := "return 1"
			if tc.replicaSet {
				replica = "return 0"
			}
			script := `set -u
COLLECTOR_HOST=collector.c8s.test C8S_OPERATOR_KEY=key C8S_TA_GENESIS=g0 ROUTES_READ_PAUSE=0 UNSUPPORTED=77
ta_replica_set() { ` + replica + `; }
scratch() { pwd; }
ta_vm_url() { echo https://ta.test:8443; }
ta_pin() { echo pin.json; }
chain_entry_bin() { echo ./tool; }
printf '#!/usr/bin/env bash\necho "$*" >args\nwhile [ $# -gt 0 ]; do [ "$1" != --payload ] || cp "$2" sent.json; shift; done\n' >tool
chmod +x tool
rt() { [ "$(cat read)" != fail ] || return 1; cat read; }
` + fn + "\nchain_entry " + tc.call
			out, status := runShell(t, dir, script)
			if status != tc.wantStatus {
				t.Fatalf("status %d, want %d:\n%s", status, tc.wantStatus, out)
			}
			args, err := os.ReadFile(filepath.Join(dir, "args"))
			if tc.wantArgs == "" && tc.wantHosts == "" {
				if err == nil {
					t.Fatalf("the tool ran: %s", args)
				}
				return
			}
			if tc.wantArgs != "" && strings.TrimSpace(string(args)) != tc.wantArgs {
				t.Fatalf("the tool ran with\n%s\nwant\n%s", args, tc.wantArgs)
			}
			if tc.wantHosts != "" {
				hosts, _ := runShell(t, dir, `jq -r '.hosts | keys[]' sent.json`)
				if got := strings.Join(strings.Fields(hosts), " "); got != tc.wantHosts {
					t.Fatalf("hosts %q, want %q", got, tc.wantHosts)
				}
			}
		})
	}
}

// A replica set's signed write starts from the document read under the pin.
func TestReplicaSetWriteSignsTheAttestedDocument(t *testing.T) {
	for _, tool := range []string{"jq", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	fn := shellFunc(t, "remote.sh", "allowlist_replace")
	for _, tc := range []struct{ name, write, want string }{
		{"put", "allowlist_replace fixture entry.json", "attested fixture stale"},
		{"delete", "allowlist_replace stale", "attested"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "entry.json"), []byte(`{"containers":[]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			script := `set -u
C8S_TA_GENESIS=genesis C8S_OPERATOR_KEY=key C8S_ROOT=.
ta_replica_set() { return 0; }
ta_pin() { echo pin.json; }
ta_vm_url() { echo https://ta.test:8443; }
scratch() { pwd; }
held_head() { echo "cluster 1:head"; }
served_allowlist() { echo "the open read was called" >&2; return 1; }
al() { echo "the front door was read" >&2; return 1; }
go() { cat; }
c8s() {
    case "$1 $2 ${3:-}" in
    "allowlist export "*)
        [ "$*" = "allowlist export --url https://ta.test:8443 --image-policy-file pin.json" ] || { echo "unexpected export: $*" >&2; return 1; }
        echo '{"workloads":{"attested":{},"stale":{}}}' ;;
    "ta ha prepare-policy")
        while [ $# -gt 1 ]; do [ "$1" != --file ] || cp "$2" signed.json; shift; done ;;
    esac
}
` + fn + "\n" + tc.write
			out, status := runShell(t, dir, script)
			if status != 0 {
				t.Fatalf("status %d:\n%s", status, out)
			}
			names, _ := runShell(t, dir, `jq -r '.workloads | keys | join(" ")' signed.json`)
			if got := strings.TrimSpace(names); got != tc.want {
				t.Fatalf("signed the workloads %q, want %q", got, tc.want)
			}
		})
	}
}

// router_logs answers unsupported only when no router pod's log can be read.
func TestRouterLogs(t *testing.T) {
	script := `ROUTER_NS=r ROUTER_DEPLOY=d
DIAL='Error from server: Get "https://10.0.0.1:10250/containerLogs/r/p/ta-attest?tailLines=200": dial unix /x.sock: connect: no such file'
kubectl() {
    case "$*" in
    *"get deploy"*) echo '{"spec":{"selector":{"matchLabels":{"app":"r"}}}}' ;;
    *"get pods"*) case "$PODS" in fail) echo "forbidden" >&2; return 1 ;; none) ;; *) echo "pod/a pod/b" ;; esac ;;
    *"logs pod/a"*) if [ "$A" = dial ]; then echo "$DIAL"; return 1; else echo "backend request failed host=a"; fi ;;
    *"logs pod/b"*) if [ "$B" = dial ]; then echo "$DIAL"; return 1; else echo "backend request failed host=b"; fi ;;
    esac
}
` + shellFunc(t, "common.sh", "router_logs") + "\n" + shellFunc(t, "common.sh", "kubelet_undialled") + "\nrouter_logs"
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("no jq")
	}
	for _, tc := range []struct {
		pods, a, b string // pods: "fail", "none", or two pods
		wantStatus int
		// wantLines are the pods whose log line comes back.
		wantLines []string
	}{
		{a: "dial", b: "dial", wantStatus: 77},
		{a: "ok", b: "dial", wantLines: []string{"a"}},
		{a: "dial", b: "ok", wantLines: []string{"b"}},
		{a: "ok", b: "ok", wantLines: []string{"a", "b"}},
		{pods: "fail", wantStatus: 1},
		{pods: "none"},
	} {
		t.Run(tc.pods+"-"+tc.a+"-"+tc.b, func(t *testing.T) {
			out, status := runShell(t, t.TempDir(), "PODS="+tc.pods+" A="+tc.a+" B="+tc.b+"\n"+script)
			if status != tc.wantStatus {
				t.Fatalf("status %d, want %d:\n%s", status, tc.wantStatus, out)
			}
			for _, pod := range []string{"a", "b"} {
				want := slices.Contains(tc.wantLines, pod)
				if got := strings.Contains(out, "backend request failed host="+pod); got != want {
					t.Fatalf("pod %s's log line present = %v, want %v:\n%s", pod, got, want, out)
				}
			}
		})
	}
}

// A route write starts from the backend's base read: remote.sh's is attested.
func TestRouteWriteStartsFromTheBackendsBaseRead(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("no jq")
	}
	base := shellFunc(t, "common.sh", "allowlist_base")
	remote := shellFunc(t, "remote.sh", "allowlist_base")
	for _, tc := range []struct{ name, override, pins, wantBody, wantMatch, wantCalls string }{
		{"the default reads the served route", "", "abc", "fixture unauthenticated", `If-Match: "9"`, "get"},
		{"remote.sh reads under the pins, version first", remote, "abc", "attested fixture", `If-Match: "7"`, "list export"},
		{"remote.sh writes nothing the pins refuse", remote, "other", "", "", "list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "entry.json"), []byte(`{"containers":[]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			script := `set -u -o pipefail
C8S_ALLOWLIST_URL=https://door.test:8443
measurement_args=(--measurements ` + tc.pins + `)
scratch() { pwd; }
allowlist_get() { echo get >>calls; printf '200 9 etag\n{"workloads":{"unauthenticated":{}}}\n'; }
c8s() {
    echo "$2" >>calls
    [ "$*" = "allowlist $2 --url https://door.test:8443 --measurements abc" ] || return 1
    case "$2" in
    list) printf 'version 7: 1 workload(s)\n\n  attested\n' ;;
    export) echo '{"workloads":{"attested":{}}}' ;;
    esac
}
write_token() { echo token; }
allowlist_request() { cp "$3" put.json; echo "$7" >if-match; echo 204; }
` + base + "\n" + tc.override + "\n" + shellFunc(t, "common.sh", "allowlist_replace") + `
allowlist_replace fixture entry.json`
			out, status := runShell(t, dir, script)
			if (status != 0) != (tc.wantBody == "") {
				t.Fatalf("status %d:\n%s", status, out)
			}
			got, _ := runShell(t, dir, `[ ! -e put.json ] || jq -r '.workloads | keys | join(" ")' put.json
[ ! -e if-match ] || cat if-match
tr '\n' ' ' <calls`)
			want := tc.wantBody + "\n" + tc.wantMatch + "\n" + tc.wantCalls + " "
			if tc.wantBody == "" {
				want = tc.wantCalls + " "
			}
			if got != want {
				t.Fatalf("wrote, matched and read:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// tool_bin builds a tool the backend hands the operator key on every call, in
// this account's cache directory, never scratch, and refuses a directory
// another account could have planted (a writable one, a symlink, or none it
// could create) or could rename away (one under a directory it can write).
func TestToolBin(t *testing.T) {
	fn := shellFunc(t, "remote.sh", "tool_bin")
	for _, tc := range []struct {
		name string
		// setup prepares $S/c8s-conformance-tools, $S being XDG_CACHE_HOME.
		setup string
		// cache, when set, is XDG_CACHE_HOME below $S.
		cache      string
		wantStatus int
		wantBuilds int
	}{
		{name: "builds into a new private directory", wantBuilds: 1},
		{name: "builds again over its own build", setup: `mkdir -m 700 "$S/c8s-conformance-tools" && printf '#!/bin/sh\n' > "$S/c8s-conformance-tools/tool" && chmod +x "$S/c8s-conformance-tools/tool"`, wantBuilds: 1},
		{name: "a directory others can write", setup: `mkdir -m 777 "$S/c8s-conformance-tools" && chmod 777 "$S/c8s-conformance-tools"`, wantStatus: 1},
		{name: "a symlink", setup: `mkdir -m 700 "$S/elsewhere" && ln -s "$S/elsewhere" "$S/c8s-conformance-tools"`, wantStatus: 1},
		{name: "a file", setup: `: > "$S/c8s-conformance-tools"`, wantStatus: 1},
		{name: "under a directory others can write", setup: `mkdir -m 777 "$S/open" && chmod 777 "$S/open"`, cache: "open/cache", wantStatus: 1},
		{name: "under a sticky directory others can write", setup: `mkdir -m 1777 "$S/sticky" && chmod 1777 "$S/sticky"`, cache: "sticky/cache", wantBuilds: 1},
		{name: "a new cache path under umask 002", setup: `umask 002`, cache: "new/cache", wantBuilds: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o755); err != nil { // whatever the caller's umask made it
				t.Fatal(err)
			}
			resolved, err := filepath.EvalSymlinks(dir)
			if err != nil {
				t.Fatal(err)
			}
			script := `set -u
S=` + strconv.Quote(dir) + `
CACHE=` + strconv.Quote(tc.cache) + `
XDG_CACHE_HOME="$S"
scratch() { echo /tmp/shared-scratch; }
C8S_ROOT=.
go() { echo build >> "$S/builds"; printf '#!/bin/sh\n' > "${5}"; chmod +x "${5}"; }
[ -z "$CACHE" ] || XDG_CACHE_HOME="$S/$CACHE"
` + tc.setup + `
` + fn + `
tool_bin tool ./pkg`
			out, status := runShell(t, dir, script)
			if status != tc.wantStatus {
				t.Fatalf("status %d, want %d: %s", status, tc.wantStatus, out)
			}
			builds, _ := os.ReadFile(filepath.Join(dir, "builds"))
			if got := strings.Count(string(builds), "build"); got != tc.wantBuilds {
				t.Fatalf("%d builds, want %d: %s", got, tc.wantBuilds, out)
			}
			if status == 0 && strings.TrimSpace(out) != filepath.Join(resolved, tc.cache, "c8s-conformance-tools", "tool") {
				t.Fatalf("answered %q", out)
			}
		})
	}
}
