package nriimagepolicy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

var relayExit = []exit{{Range: netip.MustParsePrefix("203.0.113.7/32"), Port: 443}}

const (
	collectorDigest = "sha256:" + "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"
	collectorInit   = "sha256:" + "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	sidecarDigest   = "sha256:" + "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e"
	appDigest       = "sha256:" + "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
)

// exitsAllowlist is a served allowlist whose collector entry declares one exit
// and a declared init container, and whose app entry declares none. Extra
// entries are added as JSON members.
func exitsAllowlist(t *testing.T, extra string) *allowlist.Allowlist {
	t.Helper()
	any := func(digest string) string {
		return `{"digest":"` + digest + `","command":{"policy":"exact","argv":["/run"]},"args":{"policy":"deny"},"env":{"policy":"deny"}}`
	}
	doc := `{"schema":"c8s.allowlist/v1","workloads":{
		"collector":{"initContainers":[` + any(collectorInit) + `],"containers":[` + any(collectorDigest) + `],"egress":[{"cidr":"203.0.113.7/32","port":443}]},
		"app":{"containers":[` + any(appDigest) + `]}` + extra + `}}`
	served, err := allowlist.ParseServedJSON([]byte(strings.NewReplacer(
		"SIDECAR", any(sidecarDigest), "COLLECTOR", any(collectorDigest), "APP", any(appDigest),
	).Replace(doc)))
	if err != nil {
		t.Fatal(err)
	}
	return served
}

func running(digests ...string) []allowlist.RunningContainer {
	out := make([]allowlist.RunningContainer, 0, len(digests))
	for _, d := range digests {
		out = append(out, allowlist.RunningContainer{Digest: d, Argv: []string{"/run"}, Mounts: []allowlist.ObservedMount{}, Env: emptyEnv()})
	}
	return out
}

func emptyEnv() *allowlist.EnvObservation {
	env, err := allowlist.ObserveEnv(nil)
	if err != nil {
		panic(err)
	}
	return env
}

// The decision is a function of the set of workload containers: an entry with
// exits claims the pod once its main containers run and no other entry admits
// them, and a claimed pod runs that entry alone.
func TestDecideExits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		extra    string
		running  []string
		entry    string
		refused  string
		shadowed bool
	}{
		{name: "the collector alone holds its exit", running: []string{collectorDigest}, entry: "collector"},
		{name: "with its declared init container", running: []string{collectorInit, collectorDigest}, entry: "collector"},
		{name: "its init container alone claims nothing", running: []string{collectorInit}},
		{name: "an app pod holds nothing", running: []string{appDigest}},
		{name: "a foreign container beside the collector is refused", running: []string{appDigest, collectorDigest}, refused: "1 container(s) that entry does not declare"},
		{
			name: "an entry that also admits the collector's containers shadows its exit", running: []string{collectorDigest},
			extra: `,"with-sidecar":{"containers":[COLLECTOR,SIDECAR]}`, shadowed: true,
		},
		{
			name: "so its pods run without exits or refusals", running: []string{collectorDigest, sidecarDigest},
			extra: `,"with-sidecar":{"containers":[COLLECTOR,SIDECAR]}`, shadowed: true,
		},
		{
			name: "an unpinned entry claims nothing", running: []string{sidecarDigest},
			extra: `,"loose":{"containers":[{"digest":"` + sidecarDigest + `","command":{"policy":"exact","argv":["/run"]},"args":{"policy":"any"}}],"egress":[{"cidr":"198.51.100.7/32","port":443}]}`, shadowed: true,
		},
		{
			name: "an entry leaving env to the host claims nothing", running: []string{sidecarDigest},
			extra: `,"loose":{"containers":[{"digest":"` + sidecarDigest + `","command":{"policy":"exact","argv":["/run"]},"args":{"policy":"deny"}}],"egress":[{"cidr":"198.51.100.7/32","port":443}]}`, shadowed: true,
		},
		{
			name: "two entries with exits in one pod are refused", running: []string{collectorDigest, sidecarDigest},
			extra: `,"relay":{"containers":[SIDECAR],"egress":[{"cidr":"198.51.100.0/24","port":443}]}`, refused: "each declare exits",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := decideExits(exitsAllowlist(t, tc.extra), running(tc.running...))
			if got.entry != tc.entry {
				t.Fatalf("entry = %q, want %q", got.entry, tc.entry)
			}
			if tc.entry != "" && !slices.Equal(got.exits, relayExit) {
				t.Fatalf("exits = %v, want %v", got.exits, relayExit)
			}
			if (got.refusal == nil) != (tc.refused == "") || (got.refusal != nil && !strings.Contains(got.refusal.Error(), tc.refused)) {
				t.Fatalf("refusal = %v, want %q", got.refusal, tc.refused)
			}
			if (len(got.shadowed) > 0) != tc.shadowed {
				t.Fatalf("shadowed = %v, want %v", got.shadowed, tc.shadowed)
			}
		})
	}
}

// exitsGate is a gate holding one protected pod, whose exits are added by a
// recording stand-in for the live ruleset.
func exitsGate(t *testing.T) (*meshGate, *protectedPod, *[][]exit) {
	t.Helper()
	pod := meshPod("default", "collector", testNetNS)
	gate, state := gateWithPod(pod)
	var extended [][]exit
	gate.extend = func(_ podNamespace, _ meshPolicy, _ string, exits []exit) error {
		extended = append(extended, exits)
		return nil
	}
	gate.nodeAddress = func() (netip.Addr, error) { return netip.MustParseAddr("10.0.2.15"), nil }
	return gate, state, &extended
}

func TestBindEntryGrantsAndHoldsAPodToItsEntry(t *testing.T) {
	t.Parallel()
	gate, state, extended := exitsGate(t)
	pod := meshPod("default", "collector", testNetNS)
	if err := gate.bindEntry(pod, exitDecision{entry: "collector", exits: relayExit}); err != nil {
		t.Fatal(err)
	}
	if state.exitEntry != "collector" || len(*extended) != 1 {
		t.Fatalf("pod holds %q after %d extensions, want the collector's exit once", state.exitEntry, len(*extended))
	}
	if err := gate.bindEntry(pod, exitDecision{entry: "collector", exits: relayExit}); err != nil || len(*extended) != 1 {
		t.Fatalf("a restart of the same entry: err = %v, extensions = %d", err, len(*extended))
	}
	for name, decision := range map[string]exitDecision{
		"another entry":    {entry: "other"},
		"no entry":         {},
		"unreadable pod":   {undecided: errors.New("unresolved digest")},
		"refused outright": {refusal: errors.New("foreign")},
	} {
		if err := gate.bindEntry(pod, decision); err == nil {
			t.Fatalf("%s: a pod holding exits started it", name)
		}
	}
	if got := gate.grantedExits(pod.GetId()); !slices.Equal(got, relayExit) {
		t.Fatalf("granted exits = %v, want them unchanged", got)
	}
}

// A removed pod's exit guard is released; a pod that held no exits has none.
func TestForgetReleasesTheExitGuard(t *testing.T) {
	t.Parallel()
	gate, _, _ := exitsGate(t)
	released := recordReleases(gate)
	collector := meshPod("default", "collector", testNetNS)
	if err := gate.bindEntry(collector, exitDecision{entry: "collector", exits: relayExit}); err != nil {
		t.Fatal(err)
	}
	inode := gate.pods[collector.GetId()].netns.id.inode
	gate.forget(collector.GetId())
	if !slices.Equal(*released, []uint64{inode}) {
		t.Fatalf("forget(collector) released %v, want [%d]", *released, inode)
	}
	gate.forget(collector.GetId())
	if len(*released) != 1 {
		t.Fatalf("forget of a forgotten pod released %d guards, want 1", len(*released))
	}
}

// A grant that failed after the guard went in still releases the guard.
func TestForgetReleasesTheGuardOfAFailedGrant(t *testing.T) {
	t.Parallel()
	gate, state, _ := exitsGate(t)
	released := recordReleases(gate)
	gate.extend = func(podNamespace, meshPolicy, string, []exit) error { return errors.New("extend failed") }
	collector := meshPod("default", "collector", testNetNS)
	if err := gate.bindEntry(collector, exitDecision{entry: "collector", exits: relayExit}); err == nil {
		t.Fatal("bindEntry with a failing extend = nil, want an error")
	}
	gate.forget(collector.GetId())
	if !slices.Equal(*released, []uint64{state.netns.id.inode}) {
		t.Fatalf("forget(collector) after a failed grant released %v, want [%d]", *released, state.netns.id.inode)
	}
}

// A namespace inode the kernel reused names the guard of the sandbox holding
// it now only when that sandbox is guarded.
func TestForgetWithAReusedNamespace(t *testing.T) {
	t.Parallel()
	for name, reusing := range map[string]struct {
		state       *protectedPod
		wantRelease int
	}{
		"guarded":  {&protectedPod{netns: testNamespace(), exits: relayExit, guarded: true}, 0},
		"no exits": {&protectedPod{netns: testNamespace()}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			gate, state, _ := exitsGate(t)
			released := recordReleases(gate)
			state.exits = relayExit
			state.guarded = true
			gate.pods["reusing-sandbox"] = reusing.state
			collector := meshPod("default", "collector", testNetNS)
			gate.forget(collector.GetId())
			if len(*released) != reusing.wantRelease {
				t.Fatalf("forget(collector) released %d guards, want %d", len(*released), reusing.wantRelease)
			}
		})
	}
}

// A sandbox recovery refused releases the guard its namespace may hold.
func TestForgetReleasesTheGuardOfARefusedRecovery(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "netns")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	described, err := namespaceFile(path)
	if err != nil {
		t.Fatal(err)
	}
	gate := newMeshGate(*meshRoles(), discardLogger())
	released := recordReleases(gate)
	pod := meshPod("default", "refused", path)
	pod.Pid = 0
	if err := gate.recoverPod(pod, nil, recoveredExits{}); err == nil {
		t.Fatal("recoverPod without a sandbox process = nil, want a refusal")
	}
	gate.forget(pod.GetId())
	if !slices.Equal(*released, []uint64{described.id.inode}) {
		t.Fatalf("forget(refused) released %v, want [%d]", *released, described.id.inode)
	}
}

// After recovery, only the guards of gone namespaces and of sandboxes that
// verified without exits are swept.
func TestSweepExitGuards(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	namespace := func(name string) (string, uint64) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		described, err := namespaceFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return path, described.id.inode
	}
	guardedPath, guardedInode := namespace("guarded")
	plainPath, plainInode := namespace("plain")
	refusedPath, refusedInode := namespace("refused")
	offRecordPath, offRecordInode := namespace("off-record")
	const goneInode = 1 << 40

	gate := newMeshGate(*meshRoles(), discardLogger())
	released := recordReleases(gate)
	gate.guards = func() ([]uint64, error) {
		return []uint64{guardedInode, plainInode, refusedInode, offRecordInode, goneInode}, nil
	}
	guarded := meshPod("default", "guarded", guardedPath)
	plain := meshPod("default", "plain", plainPath)
	refused := meshPod("default", "refused", refusedPath)
	offRecord := meshPod("default", "off-record", offRecordPath)
	gone := meshPod("default", "gone", filepath.Join(dir, "gone"))
	for _, pod := range []*api.PodSandbox{guarded, plain, refused, offRecord, gone} {
		pod.Id = pod.GetName()
	}
	gate.pods["guarded"] = &protectedPod{netns: podNamespace{guardedPath, fileID{inode: guardedInode}}, exits: relayExit, guarded: true}
	gate.pods["plain"] = &protectedPod{netns: podNamespace{plainPath, fileID{inode: plainInode}}}
	gate.pods["refused"] = &protectedPod{refusal: errors.New("refused")}

	gate.sweepExitGuards([]*api.PodSandbox{guarded, plain, refused, offRecord, gone})
	slices.Sort(*released)
	want := []uint64{plainInode, goneInode}
	slices.Sort(want)
	if !slices.Equal(*released, want) {
		t.Fatalf("sweepExitGuards released %v, want %v", *released, want)
	}
}

// A sweep that cannot read the node's guards releases nothing.
func TestSweepExitGuardsWithoutAGuardList(t *testing.T) {
	t.Parallel()
	gate := newMeshGate(*meshRoles(), discardLogger())
	released := recordReleases(gate)
	gate.guards = func() ([]uint64, error) { return nil, errors.New("netlink refused") }
	gate.sweepExitGuards([]*api.PodSandbox{meshPod("default", "pod", testNetNS)})
	if len(*released) != 0 {
		t.Fatalf("sweepExitGuards without a guard list released %v, want none", *released)
	}
}

func recordReleases(gate *meshGate) *[]uint64 {
	var released []uint64
	gate.release = func(inode uint64) error {
		released = append(released, inode)
		return nil
	}
	return &released
}

// Without exits held, an unreadable pod grants nothing and refuses nothing.
func TestBindEntryWithoutExitsHeld(t *testing.T) {
	t.Parallel()
	gate, state, extended := exitsGate(t)
	pod := meshPod("default", "app", testNetNS)
	for _, decision := range []exitDecision{{}, {undecided: errors.New("no allowlist yet")}, {shadowed: []string{"collector"}}} {
		if err := gate.bindEntry(pod, decision); err != nil {
			t.Fatalf("bindEntry(%+v) = %v", decision, err)
		}
	}
	if state.exitEntry != "" || len(*extended) != 0 {
		t.Fatalf("pod holds %q after %d extensions, want nothing", state.exitEntry, len(*extended))
	}
}

// An exit into the cluster, onto this node, or onto the port a platform role
// dials outside the cluster is refused before the ruleset is touched, and so
// is every exit where the node cannot name what is off limits, including an
// exit of an address family with no trusted cluster range.
func TestBindEntryRefusesAnExitIntoTheClusterOrOntoTheNode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		exit  string
		port  uint16
		wants string
	}{
		{exit: "10.52.3.0/24", wants: "overlaps the cluster range 10.52.0.0/16"},
		{exit: "10.0.0.0/8", wants: "overlaps the cluster range 10.52.0.0/16"},
		{exit: "10.0.2.15/32", wants: "reaches 10.0.2.15"},
		{exit: "203.0.113.7/32", port: 8443, wants: "is the port the get-cert role dials"},
		{exit: "2001:db8::7/128", wants: "names no IPv6 cluster range"},
	} {
		gate, state, extended := exitsGate(t)
		pod := meshPod("default", "collector", testNetNS)
		port := tc.port
		if port == 0 {
			port = 8400
		}
		exits := []exit{{Range: netip.MustParsePrefix(tc.exit), Port: port}}
		err := gate.bindEntry(pod, exitDecision{entry: "collector", exits: exits})
		if err == nil || !strings.Contains(err.Error(), tc.wants) {
			t.Fatalf("exit %s: err = %v, want %q", tc.exit, err, tc.wants)
		}
		if state.exitEntry != "" || len(*extended) != 0 {
			t.Fatalf("exit %s: a refused grant changed the pod", tc.exit)
		}
	}

	gate, _, _ := exitsGate(t)
	pod := meshPod("default", "collector", testNetNS)
	gate.nodeAddress = func() (netip.Addr, error) { return netip.Addr{}, errors.New("unknown") }
	if err := gate.bindEntry(pod, exitDecision{entry: "collector", exits: relayExit}); err == nil || !strings.Contains(err.Error(), "off this node") {
		t.Fatalf("err = %v, want a refusal without the node's address", err)
	}
	gate.nodeAddress = func() (netip.Addr, error) { return netip.MustParseAddr("10.0.2.15"), nil }
	gate.policy.ClusterRanges = nil
	if err := gate.bindEntry(pod, exitDecision{entry: "collector", exits: relayExit}); err == nil || !strings.Contains(err.Error(), "names no IPv4 cluster range") {
		t.Fatalf("err = %v, want a refusal without cluster ranges", err)
	}
}

// recovered builds the workload-container view of the given launches.
func recovered(digests ...string) []workloadclaims.SandboxContainer {
	out := make([]workloadclaims.SandboxContainer, 0, len(digests))
	for _, d := range digests {
		out = append(out, workloadclaims.SandboxContainer{Digest: d, Argv: []string{"/run"}, Mounts: []allowlist.ObservedMount{}, Env: emptyEnv()})
	}
	return out
}

// A running sandbox's exit grant is reconstructed from the served allowlist and
// the runtime's launches; with no served allowlist it is empty with a cause.
func TestRecoveredExitsReconstructsTheGrant(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		running   []string // digests the runtime reports for the sandbox
		wantEntry string
		wantExits []exit
		wantCause bool // the match refused the pod, so the empty grant carries a cause
	}{
		{"collector alone", []string{collectorDigest}, "collector", relayExit, false},
		{"collector with a foreign container", []string{collectorDigest, appDigest}, "", nil, true},
		{"app alone", []string{appDigest}, "", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newCachedPlugin(&config{Policy: policyConfig{Mode: ModeFailClosed}}, exitsAllowlist(t, ""))
			p.SetReady()

			got := p.recoveredExits(recovered(tc.running...))
			if (got.cause != nil) != tc.wantCause {
				t.Fatalf("recoveredExits cause = %v, want a cause: %v", got.cause, tc.wantCause)
			}
			if got.entry != tc.wantEntry || !slices.Equal(got.exits, tc.wantExits) {
				t.Fatalf("recoveredExits = {entry:%q exits:%v}, want {entry:%q exits:%v}", got.entry, got.exits, tc.wantEntry, tc.wantExits)
			}
		})
	}

	p := &plugin{policy: newPolicyStore(nil, localClock()), mesh: newMeshGate(*meshRoles(), discardLogger())}
	if got := p.recoveredExits(recovered(collectorDigest)); got.cause == nil || got.exits != nil || got.entry != "" {
		t.Fatalf("recoveredExits with no served allowlist = %+v, want an empty grant with a cause", got)
	}
}

// Through StartContainer with a real inventory: a pod's outcome depends on the
// set of containers it runs, not on the order they start in, and a restart or
// a declared init container keeps the match.
func TestStartContainerDecidesExitsWhateverTheStartOrder(t *testing.T) {
	t.Parallel()
	type start struct {
		digest string
		ok     bool
	}
	for _, tc := range []struct {
		name   string
		starts []start
		exits  bool
	}{
		{"collector alone", []start{{collectorDigest, true}}, true},
		{"declared init container, then collector", []start{{collectorInit, true}, {collectorDigest, true}}, true},
		{"collector restarted", []start{{collectorDigest, true}, {collectorDigest, true}}, true},
		{"collector, then a foreign container", []start{{collectorDigest, true}, {appDigest, false}}, true},
		{"a foreign container, then collector", []start{{appDigest, true}, {collectorDigest, false}}, false},
		{"an undeclared init container, then collector", []start{{appDigest, true}, {collectorInit, true}, {collectorDigest, false}}, false},
		{"app alone", []start{{appDigest, true}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newCachedPlugin(&config{Policy: policyConfig{Mode: ModeFailClosed}}, exitsAllowlist(t, ""))
			p.SetReady()
			p.inventory = newAdmissionInventory(t.TempDir())
			pod := meshPod("default", "pod", testNetNS)
			p.inventory.recordSandbox(pod.GetId())
			p.mesh.pods[pod.GetId()] = &protectedPod{netns: testNamespace(), kubeNamespace: "default"}
			extensions := 0
			p.mesh.extend = func(podNamespace, meshPolicy, string, []exit) error { extensions++; return nil }
			p.mesh.nodeAddress = func() (netip.Addr, error) { return netip.MustParseAddr("10.0.2.15"), nil }

			for i, s := range tc.starts {
				ctr := makeCtrWithImageArgs(pod.GetId(), fmt.Sprintf("c%d", i), "registry/repo@"+s.digest, []string{"/run"})
				err := p.StartContainer(context.Background(), pod, ctr)
				if (err == nil) != s.ok {
					t.Fatalf("start %d (%s): err = %v, want ok=%v", i, s.digest[:13], err, s.ok)
				}
			}
			if held := p.mesh.grantedExits(pod.GetId()) != nil; held != tc.exits || (tc.exits && extensions != 1) {
				t.Fatalf("exits held = %v after %d extensions, want %v once", held, extensions, tc.exits)
			}
		})
	}
}

// A pod CVM's egress is its ruleset's own: an entry's exits are neither
// granted nor held against it, so the node's off-limits checks, which name
// cluster ranges and a node address the CVM has none of, never refuse its
// containers.
func TestBindEntryGrantsNoExitInAPodCVM(t *testing.T) {
	t.Parallel()
	gate, state, extended := exitsGate(t)
	gate.policy.Pod = &podMeshPolicy{}
	gate.policy.ClusterRanges = nil
	pod := meshPod("default", "collector", testNetNS)
	if err := gate.bindEntry(pod, exitDecision{entry: "collector", exits: relayExit}); err != nil {
		t.Fatalf("bindEntry = %v", err)
	}
	if state.exitEntry != "" || len(*extended) != 0 || len(gate.grantedExits(pod.GetId())) != 0 {
		t.Fatalf("pod holds %q after %d extensions, want nothing", state.exitEntry, len(*extended))
	}
}

// A running pod holds its exits only while the allowlist in force grants them:
// a document that narrows or removes its entry, or lets another entry admit
// its containers too, ends the pod through the node's recheck, so its
// controller replaces it under the exits in force. A document that keeps or
// widens the entry's exits leaves it running.
func TestAnAppliedDocumentEndsAPodPastItsExits(t *testing.T) {
	t.Parallel()
	pinned := `{"digest":"` + collectorDigest + `","command":{"policy":"exact","argv":["/run"]},"args":{"policy":"deny"},"env":{"policy":"deny"}}`
	for _, tc := range []struct {
		name  string
		doc   string
		ended string
	}{
		{name: "the same exits", doc: `"collector":{"containers":[COLLECTOR],"egress":[{"cidr":"203.0.113.7/32","port":443}]}`},
		{name: "widened", doc: `"collector":{"containers":[COLLECTOR],"egress":[{"cidr":"203.0.113.0/24","port":443},{"cidr":"198.51.100.7/32","port":443}]}`},
		{name: "narrowed to another address", doc: `"collector":{"containers":[COLLECTOR],"egress":[{"cidr":"198.51.100.7/32","port":443}]}`, ended: "no longer declares exit(s) [{203.0.113.7/32 443}]"},
		{name: "another port", doc: `"collector":{"containers":[COLLECTOR],"egress":[{"cidr":"203.0.113.7/32","port":8443}]}`, ended: "no longer declares"},
		{name: "exits dropped", doc: `"collector":{"containers":[COLLECTOR]}`, ended: "no longer declares"},
		{name: "entry removed while another admits its container", doc: `"plain":{"containers":[COLLECTOR]}`, ended: `removed entry "collector"`},
		{name: "another entry also admits it", doc: `"collector":{"containers":[COLLECTOR],"egress":[{"cidr":"203.0.113.7/32","port":443}]},"shadow":{"containers":[COLLECTOR]}`, ended: `no longer matches entry "collector" alone`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newCachedPlugin(&config{Policy: enforcing}, exitsAllowlist(t, ""))
			p.SetReady()
			p.inventory = newAdmissionInventory(t.TempDir())
			var killed []string
			p.containerd = &fakeContainerd{stop: func(_ context.Context, id string) error {
				killed = append(killed, id)
				return nil
			}}
			deleted := make(chan *api.PodSandbox, 1)
			p.deletePod = func(_ context.Context, pod *api.PodSandbox) error {
				deleted <- pod
				return nil
			}
			logs := &loggedRecords{}
			p.logger = slog.New(logs)
			pod := meshPod("default", "collector", testNetNS)
			p.inventory.recordSandbox(pod.GetId())
			p.mesh.pods[pod.GetId()] = &protectedPod{netns: testNamespace(), kubeNamespace: "default"}
			p.mesh.extend = func(podNamespace, meshPolicy, string, []exit) error { return nil }
			p.mesh.nodeAddress = func() (netip.Addr, error) { return netip.MustParseAddr("10.0.2.15"), nil }
			ctr := makeCtrWithImageArgs(pod.GetId(), "collector", "registry/repo@"+collectorDigest, []string{"/run"})
			if err := p.StartContainer(t.Context(), pod, ctr); err != nil {
				t.Fatal(err)
			}
			if entry, _ := p.mesh.heldExits(pod.GetId()); entry != "collector" {
				t.Fatalf("the pod holds the exits of %q, want collector's", entry)
			}

			doc, err := allowlist.ParseServedJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{` + strings.ReplaceAll(tc.doc, "COLLECTOR", pinned) + `}}`))
			if err != nil {
				t.Fatal(err)
			}
			target := nodeTarget{store: p.policy, recheckRunning: p.recheckRunning}
			if err := target.replace(t.Context(), doc, 2); err != nil {
				t.Fatal(err)
			}

			if tc.ended == "" {
				if len(killed) != 0 || !p.running.contains(ctr.GetId()) {
					t.Fatalf("killed %v, want the pod left running", killed)
				}
				return
			}
			if !slices.Equal(killed, []string{ctr.GetId()}) {
				t.Fatalf("killed %v, want the pod's one container", killed)
			}
			if ended := <-deleted; ended != pod {
				t.Fatalf("deleted %s/%s, want the pod past its exits", ended.GetNamespace(), ended.GetName())
			}
			attrs, ok := logs.attrs("ending a pod the policy in force no longer admits whole")
			if !ok || !strings.Contains(attrs["error"], tc.ended) {
				t.Fatalf("ended with %q, want a cause naming %q", attrs["error"], tc.ended)
			}
		})
	}
}

// A container starting again in the sandbox of a pod holding exits is admitted
// only while its entry still declares every one of them, whether or not the
// pod was deleted after the narrowing that ended it.
func TestARestartInPlaceNeedsTheExitsItsEntryStillDeclares(t *testing.T) {
	t.Parallel()
	const pinned = `{"digest":"` + collectorDigest + `","command":{"policy":"exact","argv":["/run"]},"args":{"policy":"deny"},"env":{"policy":"deny"}}`
	collector := func(egress string) *allowlist.Allowlist {
		t.Helper()
		doc, err := allowlist.ParseServedJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{"collector":{"containers":[` + pinned + `],"egress":[` + egress + `]}}}`))
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	const (
		host    = `{"cidr":"203.0.113.7/32","port":443}`
		subnet  = `{"cidr":"203.0.113.0/24","port":443}`
		another = `{"cidr":"198.51.100.7/32","port":443}`
	)
	for _, tc := range []struct {
		name     string
		granted  string
		applied  string
		refusing string
	}{
		{name: "the same exits", granted: host, applied: host},
		{name: "widened", granted: host, applied: subnet + "," + another},
		{name: "narrowed to another address", granted: host, applied: another, refusing: "[{203.0.113.7/32 443}]"},
		{name: "another port", granted: host, applied: `{"cidr":"203.0.113.7/32","port":8443}`, refusing: "[{203.0.113.7/32 443}]"},
		{name: "a held range narrowed to one address", granted: subnet, applied: host, refusing: "[{203.0.113.0/24 443}]"},
		{name: "one of two exits dropped", granted: host + "," + another, applied: host, refusing: "[{198.51.100.7/32 443}]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newCachedPlugin(&config{Policy: enforcing}, collector(tc.granted))
			p.SetReady()
			p.inventory = newAdmissionInventory(t.TempDir())
			p.containerd = &fakeContainerd{stop: func(context.Context, string) error { return nil }}
			ignored := make(chan struct{}, 1)
			p.deletePod = func(context.Context, *api.PodSandbox) error {
				ignored <- struct{}{}
				return nil
			}
			pod := meshPod("default", "collector", testNetNS)
			p.inventory.recordSandbox(pod.GetId())
			p.mesh.pods[pod.GetId()] = &protectedPod{netns: testNamespace(), kubeNamespace: "default"}
			p.mesh.extend = func(podNamespace, meshPolicy, string, []exit) error { return nil }
			p.mesh.nodeAddress = func() (netip.Addr, error) { return netip.MustParseAddr("10.0.2.15"), nil }
			first := makeCtrWithImageArgs(pod.GetId(), "collector", "registry/repo@"+collectorDigest, []string{"/run"})
			if err := p.StartContainer(t.Context(), pod, first); err != nil {
				t.Fatal(err)
			}

			target := nodeTarget{store: p.policy, recheckRunning: p.recheckRunning}
			if err := target.replace(t.Context(), collector(tc.applied), 2); err != nil {
				t.Fatal(err)
			}
			if tc.refusing != "" {
				<-ignored
			}

			restarted := makeCtrWithImageArgs(pod.GetId(), "collector", "registry/repo@"+collectorDigest, []string{"/run"})
			restarted.Id = "collector-restarted-id"
			err := p.StartContainer(t.Context(), pod, restarted)
			if tc.refusing == "" {
				if err != nil {
					t.Fatalf("StartContainer = %v, want the restart admitted", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "no longer declares") || !strings.Contains(err.Error(), tc.refusing) {
				t.Fatalf("StartContainer = %v, want a refusal naming %s", err, tc.refusing)
			}
		})
	}
}

// A platform role container starting again in the sandbox of a pod holding
// exits is held to the same judgment as the recheck: it starts only while the
// allowlist still grants those exits.
func TestARoleRestartInPlaceNeedsTheExitsTheSandboxHolds(t *testing.T) {
	t.Parallel()
	const pinned = `{"digest":"` + collectorDigest + `","command":{"policy":"exact","argv":["/run"]},"args":{"policy":"deny"},"env":{"policy":"deny"}}`
	document := func(workloads string) *allowlist.Allowlist {
		t.Helper()
		doc, err := allowlist.ParseServedJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{` + workloads + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	const (
		withExit    = `"collector":{"containers":[` + pinned + `],"egress":[{"cidr":"203.0.113.7/32","port":443}]}`
		withoutExit = `"collector":{"containers":[` + pinned + `]}`
		elsewhere   = `"collector":{"containers":[` + pinned + `],"egress":[{"cidr":"198.51.100.7/32","port":443}]}`
		otherEntry  = `"other":{"containers":[` + pinned + `],"egress":[{"cidr":"203.0.113.7/32","port":443}]}`
	)
	roleArgv := []string{"/c8s", "get-cert"}
	for _, tc := range []struct {
		name     string
		granted  string
		applied  string
		refusing string
	}{
		{name: "the same exits", granted: withExit, applied: withExit},
		{name: "no exits held", granted: withoutExit, applied: elsewhere},
		{name: "narrowed", granted: withExit, applied: elsewhere, refusing: "no longer declares"},
		{name: "entry removed", granted: withExit, applied: otherEntry, refusing: "removed entry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config{Policy: enforcing, Allowlist: allowlistConfig{Base: roleBase(t, pushDigestB, allowlist.RoleCredentials, roleArgv)}}
			p, _ := newCachedPlugin(cfg, document(tc.granted))
			p.SetReady()
			p.inventory = newAdmissionInventory(t.TempDir())
			p.containerd = &fakeContainerd{stop: func(context.Context, string) error { return nil }}
			p.deletePod = func(context.Context, *api.PodSandbox) error { return nil }
			pod := meshPod("default", "collector", testNetNS)
			p.inventory.recordSandbox(pod.GetId())
			p.mesh.pods[pod.GetId()] = &protectedPod{netns: testNamespace(), kubeNamespace: "default"}
			p.mesh.extend = func(podNamespace, meshPolicy, string, []exit) error { return nil }
			p.mesh.nodeAddress = func() (netip.Addr, error) { return netip.MustParseAddr("10.0.2.15"), nil }
			workload := makeCtrWithImageArgs(pod.GetId(), "collector", "registry/repo@"+collectorDigest, []string{"/run"})
			if err := p.StartContainer(t.Context(), pod, workload); err != nil {
				t.Fatal(err)
			}
			target := nodeTarget{store: p.policy, recheckRunning: p.recheckRunning}
			if err := target.replace(t.Context(), document(tc.applied), 2); err != nil {
				t.Fatal(err)
			}

			imageRef := "registry/repo@" + pushDigestB
			sidecar := makeCtrWithImageArgs(pod.GetId(), "get-cert", imageRef, roleArgv)
			if role := p.roleOf(p.observedLaunch(t.Context(), p.observeContainer(t.Context(), pod, sidecar, imageRef))); role != allowlist.RoleCredentials {
				t.Fatalf("roleOf = %q, want %q", role, allowlist.RoleCredentials)
			}
			err := p.bindExits(t.Context(), pod, sidecar, imageRef)
			if tc.refusing == "" {
				if err != nil {
					t.Fatalf("bindExits = %v, want the role container admitted", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.refusing) {
				t.Fatalf("bindExits = %v, want a refusal containing %q", err, tc.refusing)
			}
		})
	}
}
