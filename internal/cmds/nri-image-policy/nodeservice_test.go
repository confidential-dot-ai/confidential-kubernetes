package nriimagepolicy

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

const (
	nodeServiceEntry       = "volumed"
	nodeServiceVolume      = "c8s-run"
	nodeServiceSet         = "0.43.0"
	nodeServiceContainerID = "1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f901"
)

// nodeServiceContainer is the one container a node-service entry declares:
// its digest, command, args, environment and mounts all pinned.
func nodeServiceContainer(t *testing.T) allowlist.Container {
	t.Helper()
	return allowlist.Container{
		Digest:  mustDigest(t, pushDigestB),
		Command: allowlist.ArgvPolicy{Policy: allowlist.PolicyExact, Argv: []string{"/usr/local/bin/c8s", "volumed"}},
		Args:    allowlist.ArgvPolicy{Policy: allowlist.PolicyExact, Argv: []string{"--state-dir", "/var/lib/c8s"}},
		Env:     allowlist.EnvPolicy{Policy: allowlist.PolicyExact, Values: map[string]string{"C8S_LOG": "info"}},
		Mounts: allowlist.MountPolicy{Policy: allowlist.PolicyExact, Rules: []allowlist.MountRule{{
			Destination: "/run/c8s",
			Kind:        allowlist.MountEmptyDir,
			Source:      nodeServiceVolume,
		}}},
	}
}

// nodeServiceDocument is a served document whose set carries the volumed node
// service, retiring at retire when that is not nil. It is round-tripped
// through the wire form, so a test judges what a node is served.
func nodeServiceDocument(t *testing.T, retire *allowlist.Retirement) *allowlist.Allowlist {
	t.Helper()
	document := anyAllowlist(map[string]string{pushDigestA: "sidecar"})
	document.Components = map[string]allowlist.ComponentSet{nodeServiceSet: {
		Retire: retire,
		Entries: map[string]allowlist.Workload{nodeServiceEntry: {
			NodeService: true,
			Containers:  []allowlist.Container{nodeServiceContainer(t)},
		}},
	}}
	parsed, err := allowlist.ParseJSON(canonicalBody(t, document))
	if err != nil {
		t.Fatalf("node service document: %v", err)
	}
	return parsed
}

// nodeServicePlugin enforces the host-privilege rules with the volumed set applied.
func nodeServicePlugin(t *testing.T, retire *allowlist.Retirement) *plugin {
	t.Helper()
	return nodeServicePluginWith(t, nodeServiceDocument(t, retire))
}

// nodeServicePluginWith enforces the host-privilege rules with document applied.
func nodeServicePluginWith(t *testing.T, document *allowlist.Allowlist) *plugin {
	t.Helper()
	cfg := &config{
		Allowlist: allowlistConfig{Base: anyAllowlist(map[string]string{}), NodeTCB: true},
		Policy:    policyConfig{Mode: ModeFailClosed, Sandbox: SandboxEnforce},
	}
	p, _ := newCachedPlugin(cfg, document)
	p.SetReady()
	p.mountStorage = fixedStorage(allowlist.MountMemory)
	p.inventory = newAdmissionInventory(t.TempDir())
	p.nodeServiceGrants = newNodeServiceGrantRecords(filepath.Join(privateDir(t), "grants"))
	return p
}

// nodeServicePod is the pod a node service runs in: the node's network and pid
// namespaces, which the host-privilege rules refuse every other pod.
func nodeServicePod(sandboxID, podUID string) *api.PodSandbox {
	pod := sandboxedPod()
	pod.Id = sandboxID
	pod.Uid = podUID
	pod.Name = nodeServiceEntry
	pod.Linux.Namespaces = slices.DeleteFunc(pod.Linux.Namespaces, func(ns *api.LinuxNamespace) bool {
		return ns.Type == "network" || ns.Type == "uts" || ns.Type == "pid"
	})
	return pod
}

// nodeServiceSharedPod is a pod of ordinary shape, so a container beside the
// node service is admitted on its own.
func nodeServiceSharedPod(sandboxID, podUID string) *api.PodSandbox {
	pod := sandboxedPod()
	pod.Id = sandboxID
	pod.Uid = podUID
	pod.Name = nodeServiceEntry
	return pod
}

// nodeServiceLaunch is the container the entry declares, in pod.
func nodeServiceLaunch(pod *api.PodSandbox) *api.Container {
	ctr := sandboxedContainer()
	ctr.Id = nodeServiceContainerID
	ctr.Name = nodeServiceEntry
	ctr.PodSandboxId = pod.GetId()
	ctr.Args = []string{"/usr/local/bin/c8s", "volumed", "--state-dir", "/var/lib/c8s"}
	ctr.Env = []string{"C8S_LOG=info"}
	ctr.Annotations = map[string]string{annotationImageName: "registry/repo@" + pushDigestB}
	ctr.Mounts = append(mountsADenyPolicyAdmits(ctr), &api.Mount{
		Destination: "/run/c8s",
		Type:        "bind",
		Source:      "/var/lib/kubelet/pods/" + pod.GetUid() + "/volumes/kubernetes.io~empty-dir/" + nodeServiceVolume,
	})
	return ctr
}

// admitNodeService starts a container of a node service's pod through the
// final check, where the host-privilege rules apply, and keeps what it admits
// running and recorded as StartContainer does.
func admitNodeService(t *testing.T, p *plugin, pod *api.PodSandbox, ctr *api.Container) (imageVerdict, string) {
	t.Helper()
	imageRef := ctr.GetAnnotations()[annotationImageName]
	ctr.State = api.ContainerState_CONTAINER_RUNNING
	p.running.add(pod, ctr)
	verdict, reason := p.checkContainerPhase(t.Context(), p.cfg, pod, ctr, imageRef, launchFinal)
	if verdict == verdictDeny {
		p.running.remove(ctr.GetId())
	} else {
		p.recordForInventory(t.Context(), pod, ctr, imageRef)
	}
	return verdict, reason
}

// nodeServiceRelaunch is the entry's container started again in pod under a
// container ID of its own.
func nodeServiceRelaunch(pod *api.PodSandbox) *api.Container {
	ctr := nodeServiceLaunch(pod)
	ctr.Id = "2" + nodeServiceContainerID[1:]
	return ctr
}

// The entry pins the whole launch, so a pod that changes one argument, one
// variable or one mount holds the node's privilege no longer.
func TestNodeServiceNeedsTheLaunchItsEntryPins(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*api.Container)
		want   imageVerdict
	}{
		{name: "the launch the entry pins", change: func(*api.Container) {}, want: verdictAllow},
		{
			name:   "another argument",
			change: func(c *api.Container) { c.Args = append(c.Args, "--debug") },
			want:   verdictDeny,
		},
		{
			name:   "another variable value",
			change: func(c *api.Container) { c.Env = []string{"C8S_LOG=debug"} },
			want:   verdictDeny,
		},
		{
			name:   "another volume behind its mount",
			change: func(c *api.Container) { c.Mounts[len(c.Mounts)-1].Source = podVolumeSource("attacker") },
			want:   verdictDeny,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := nodeServicePlugin(t, nil)
			pod := nodeServicePod(testSandboxID, testPodUID)
			ctr := nodeServiceLaunch(pod)
			tc.change(ctr)
			if verdict, reason := admitNodeService(t, p, pod, ctr); verdict != tc.want {
				t.Fatalf("verdict = %d %q, want %d", verdict, reason, tc.want)
			}
		})
	}
}

// A node service runs alone in its pod, whichever container the control plane
// starts first and whatever it calls it: the rules read the launches admission
// cleared in the sandbox, not the names the control plane chose.
func TestNodeServiceRunsAloneInItsPod(t *testing.T) {
	t.Parallel()
	sidecar := func(name string) func(*api.PodSandbox) *api.Container {
		return func(pod *api.PodSandbox) *api.Container {
			ctr := nodeServiceLaunch(pod)
			ctr.Id = "2" + nodeServiceContainerID[1:]
			ctr.Name = name
			ctr.Annotations = map[string]string{annotationImageName: "registry/repo@" + pushDigestA}
			return ctr
		}
	}
	for _, tc := range []struct {
		name  string
		first func(*api.PodSandbox) *api.Container
		next  func(*api.PodSandbox) *api.Container
	}{
		{name: "the node service first", first: nodeServiceLaunch, next: sidecar("sidecar")},
		{name: "the other container first", first: sidecar("sidecar"), next: nodeServiceLaunch},
		{name: "the node service before a container of its own name", first: nodeServiceLaunch, next: sidecar(nodeServiceEntry)},
		{name: "a container of the node service's own name first", first: sidecar(nodeServiceEntry), next: nodeServiceLaunch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := nodeServicePlugin(t, nil)
			pod := nodeServiceSharedPod(testSandboxID, testPodUID)
			if verdict, reason := admitNodeService(t, p, pod, tc.first(pod)); verdict == verdictDeny {
				t.Fatalf("the pod's first container was refused: %d %q", verdict, reason)
			}
			verdict, reason := admitNodeService(t, p, pod, tc.next(pod))
			if verdict != verdictDeny || !strings.Contains(reason, "alone in its pod") {
				t.Fatalf("verdict = %d %q, want a refusal naming the rule", verdict, reason)
			}
		})
	}
}

// A second container of the node service's own launch is refused too: it has a
// container ID of its own, which the launch the sandbox recorded does not show.
func TestASecondContainerOfTheNodeServiceIsRefused(t *testing.T) {
	t.Parallel()
	p := nodeServicePlugin(t, nil)
	pod := nodeServicePod(testSandboxID, testPodUID)
	if verdict, reason := admitNodeService(t, p, pod, nodeServiceLaunch(pod)); verdict != verdictAllow {
		t.Fatalf("the node's one node service was refused: %d %q", verdict, reason)
	}
	twin := nodeServiceRelaunch(pod)
	verdict, reason := admitNodeService(t, p, pod, twin)
	if verdict != verdictDeny || !strings.Contains(reason, "alone in its pod") {
		t.Fatalf("verdict = %d %q, want a refusal naming the rule", verdict, reason)
	}
}

// The kubelet starts the entry's container again under a new ID once the
// first is gone, in the pod that holds the node service.
func TestTheNodeServiceStartsAgainUnderANewContainerID(t *testing.T) {
	t.Parallel()
	p := nodeServicePlugin(t, nil)
	pod := nodeServicePod(testSandboxID, testPodUID)
	first := nodeServiceLaunch(pod)
	if verdict, reason := admitNodeService(t, p, pod, first); verdict != verdictAllow {
		t.Fatalf("the node's one node service was refused: %d %q", verdict, reason)
	}
	if err := p.RemoveContainer(t.Context(), pod, first); err != nil {
		t.Fatal(err)
	}
	restarted := nodeServiceRelaunch(pod)
	if verdict, reason := admitNodeService(t, p, pod, restarted); verdict != verdictAllow {
		t.Fatalf("the restarted node service was refused: %d %q", verdict, reason)
	}
}

// The kubelet keeps a crashed container until its replacement runs, so the
// stopped predecessor does not keep the node service from starting again.
func TestTheNodeServiceStartsAgainBesideItsStoppedPredecessor(t *testing.T) {
	t.Parallel()
	p := nodeServicePlugin(t, nil)
	pod := nodeServicePod(testSandboxID, testPodUID)
	crashed := nodeServiceLaunch(pod)
	if verdict, reason := admitNodeService(t, p, pod, crashed); verdict != verdictAllow {
		t.Fatalf("the node's one node service was refused: %d %q", verdict, reason)
	}
	crashed.State = api.ContainerState_CONTAINER_STOPPED
	if _, err := p.StopContainer(t.Context(), pod, crashed); err != nil {
		t.Fatal(err)
	}
	restarted := nodeServiceRelaunch(pod)
	if verdict, reason := admitNodeService(t, p, pod, restarted); verdict != verdictAllow {
		t.Fatalf("the restarted node service was refused: %d %q", verdict, reason)
	}
}

// A stop reported before the container started leaves it on the running set,
// so a second copy of the node service stays refused.
func TestAStopBeforeTheStartKeepsASecondCopyRefused(t *testing.T) {
	t.Parallel()
	p := nodeServicePlugin(t, nil)
	pod := nodeServicePod(testSandboxID, testPodUID)
	first := nodeServiceLaunch(pod)
	if verdict, reason := admitNodeService(t, p, pod, first); verdict != verdictAllow {
		t.Fatalf("the node's one node service was refused: %d %q", verdict, reason)
	}
	first.State = api.ContainerState_CONTAINER_CREATED
	if _, err := p.StopContainer(t.Context(), pod, first); err != nil {
		t.Fatal(err)
	}
	twin := nodeServiceRelaunch(pod)
	verdict, reason := admitNodeService(t, p, pod, twin)
	if verdict != verdictDeny || !strings.Contains(reason, "alone in its pod") {
		t.Fatalf("verdict = %d %q, want a refusal naming the rule", verdict, reason)
	}
}

// One pod on the node runs a node service, and its removal lets the next one
// take over.
func TestNodeServiceRunsInOnePodOnTheNode(t *testing.T) {
	t.Parallel()
	p := nodeServicePlugin(t, nil)
	running := nodeServicePod(testSandboxID, testPodUID)
	if verdict, reason := admitNodeService(t, p, running, nodeServiceLaunch(running)); verdict != verdictAllow {
		t.Fatalf("the node's one node service was refused: %d %q", verdict, reason)
	}
	replacement := nodeServicePod("def456sandbox", "66666666-7777-8888-9999-000000000000")
	verdict, reason := admitNodeService(t, p, replacement, nodeServiceLaunch(replacement))
	if verdict != verdictDeny || !strings.Contains(reason, "one pod on the node") {
		t.Fatalf("verdict = %d %q, want a refusal naming the rule", verdict, reason)
	}
	if err := p.RemovePodSandbox(t.Context(), running); err != nil {
		t.Fatal(err)
	}
	if verdict, reason := admitNodeService(t, p, replacement, nodeServiceLaunch(replacement)); verdict != verdictAllow {
		t.Fatalf("the replacement was refused once the first pod was gone: %d %q", verdict, reason)
	}
}

// One pod on the node runs a node service whatever its entry is named: a
// release that renames the entry, as one naming it by its content does, still
// waits for the previous release's pod to go.
func TestOnePodOnTheNodeRunsANodeServiceWhateverItsEntryIsNamed(t *testing.T) {
	t.Parallel()
	const retiring, current = "0.43.0", "0.44.0"
	// releases is a document with a retiring set and a current one, whose
	// node-service entries are named oldName and newName and pin the launch
	// under pushDigestB and pushDigestC.
	releases := func(t *testing.T, oldName, newName string) *allowlist.Allowlist {
		t.Helper()
		entry := func(digest string) allowlist.Workload {
			c := nodeServiceContainer(t)
			c.Digest = mustDigest(t, digest)
			return allowlist.Workload{NodeService: true, Containers: []allowlist.Container{c}}
		}
		document := anyAllowlist(map[string]string{pushDigestA: "sidecar"})
		document.Components = map[string]allowlist.ComponentSet{
			retiring: {
				Retire:  &allowlist.Retirement{Deadline: allowlist.Deadline{Time: time.Now().Add(time.Hour).UTC().Truncate(time.Second)}},
				Entries: map[string]allowlist.Workload{oldName: entry(pushDigestB)},
			},
			current: {Entries: map[string]allowlist.Workload{newName: entry(pushDigestC)}},
		}
		parsed, err := allowlist.ParseJSON(canonicalBody(t, document))
		if err != nil {
			t.Fatalf("node service document: %v", err)
		}
		return parsed
	}
	launch := func(pod *api.PodSandbox, digest string) *api.Container {
		ctr := nodeServiceLaunch(pod)
		ctr.Id = digest[len(digest)-1:] + nodeServiceContainerID[1:]
		ctr.Annotations = map[string]string{annotationImageName: "registry/repo@" + digest}
		return ctr
	}
	const renamedOld, renamedNew = "c8s-volumed-0a0a0a", "c8s-volumed-1b1b1b"
	for _, tc := range []struct {
		name             string
		oldName, newName string
		first, second    string
	}{
		{name: "the previous release first, under another name", oldName: renamedOld, newName: renamedNew, first: pushDigestB, second: pushDigestC},
		{name: "the next release first, under another name", oldName: renamedOld, newName: renamedNew, first: pushDigestC, second: pushDigestB},
		{name: "both releases under one name", oldName: "volumed", newName: "volumed", first: pushDigestB, second: pushDigestC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := nodeServicePluginWith(t, releases(t, tc.oldName, tc.newName))
			running := nodeServicePod(testSandboxID, testPodUID)
			if verdict, reason := admitNodeService(t, p, running, launch(running, tc.first)); verdict != verdictAllow {
				t.Fatalf("the node's one node service was refused: %d %q", verdict, reason)
			}
			replacement := nodeServicePod("def456sandbox", "66666666-7777-8888-9999-000000000000")
			verdict, reason := admitNodeService(t, p, replacement, launch(replacement, tc.second))
			if verdict != verdictDeny || !strings.Contains(reason, "one pod on the node") {
				t.Fatalf("verdict = %d %q, want a refusal naming the rule", verdict, reason)
			}
			if err := p.RemovePodSandbox(t.Context(), running); err != nil {
				t.Fatal(err)
			}
			if verdict, reason := admitNodeService(t, p, replacement, launch(replacement, tc.second)); verdict != verdictAllow {
				t.Fatalf("the replacement was refused once the first pod was gone: %d %q", verdict, reason)
			}
		})
	}
}

// The node-service rules refuse what the inventory cannot answer for, naming
// what they could not judge: a pod with a container recorded without a
// resolved digest, or a node that keeps no inventory. Another pod's unreadable
// records leave an ordinary container admitted.
func TestNodeServiceRulesRefuseRecordsTheyCannotRead(t *testing.T) {
	t.Parallel()
	sidecar := func(pod *api.PodSandbox) *api.Container {
		ctr := nodeServiceLaunch(pod)
		ctr.Id = "2" + nodeServiceContainerID[1:]
		ctr.Name = "sidecar"
		ctr.Annotations = map[string]string{annotationImageName: "registry/repo@" + pushDigestA}
		return ctr
	}
	// ranUnrecordedIn leaves a pod's records unreadable: a container ran there
	// and was removed before its digest resolved.
	ranUnrecordedIn := func(sandboxID string) func(*testing.T, *plugin) {
		return func(_ *testing.T, p *plugin) {
			p.inventory.record("unresolved", sandboxID, "previous", "", nil, nil)
			p.inventory.remove("unresolved")
		}
	}
	const otherSandboxID = "def456sandbox"
	for _, tc := range []struct {
		name   string
		before func(t *testing.T, p *plugin)
		pod    *api.PodSandbox
		launch func(*api.PodSandbox) *api.Container
		names  string
	}{
		{
			name:   "a node service in a pod an unrecorded container ran in",
			before: ranUnrecordedIn(testSandboxID),
			pod:    nodeServicePod(testSandboxID, testPodUID),
			launch: nodeServiceLaunch,
			names:  testSandboxID,
		},
		{
			name: "a second node service while the first pod's records are unreadable",
			before: func(t *testing.T, p *plugin) {
				first := nodeServicePod(testSandboxID, testPodUID)
				if verdict, reason := admitNodeService(t, p, first, nodeServiceLaunch(first)); verdict != verdictAllow {
					t.Fatalf("the node's one node service was refused: %d %q", verdict, reason)
				}
				ranUnrecordedIn(testSandboxID)(t, p)
			},
			pod:    nodeServicePod(otherSandboxID, "66666666-7777-8888-9999-000000000000"),
			launch: nodeServiceLaunch,
			names:  testSandboxID,
		},
		{
			name:   "a node service on a node that keeps no inventory",
			before: func(t *testing.T, p *plugin) { p.inventory = nil },
			pod:    nodeServicePod(testSandboxID, testPodUID),
			launch: nodeServiceLaunch,
			names:  nodeServiceEntry,
		},
		{
			name:   "an ordinary container in a pod whose records are unreadable",
			before: ranUnrecordedIn(testSandboxID),
			pod:    nodeServiceSharedPod(testSandboxID, testPodUID),
			launch: sidecar,
			names:  testSandboxID,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := nodeServicePlugin(t, nil)
			tc.before(t, p)
			verdict, reason := admitNodeService(t, p, tc.pod, tc.launch(tc.pod))
			if verdict != verdictDeny || !strings.Contains(reason, tc.names) {
				t.Fatalf("verdict = %d %q, want a refusal naming %s", verdict, reason, tc.names)
			}
		})
	}
	t.Run("an ordinary container beside another pod's unreadable records", func(t *testing.T) {
		p := nodeServicePlugin(t, nil)
		ranUnrecordedIn(otherSandboxID)(t, p)
		pod := nodeServiceSharedPod(testSandboxID, testPodUID)
		if verdict, reason := admitNodeService(t, p, pod, sidecar(pod)); verdict == verdictDeny {
			t.Fatalf("verdict = %d %q, want the container admitted", verdict, reason)
		}
	})
}

// Admission records the node service's grant at the validation check, the hook
// whose failure fails the create, and drops the record with the container.
func TestValidationRecordsTheNodeServiceGrant(t *testing.T) {
	t.Parallel()
	p := nodeServicePlugin(t, nil)
	pod := nodeServicePod(testSandboxID, testPodUID)
	ctr := nodeServiceLaunch(pod)
	req := &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: ctr}
	if err := p.ValidateContainerAdjustment(t.Context(), req); err != nil {
		t.Fatalf("the node service's launch was refused: %v", err)
	}
	grant, err := ReadNodeServiceGrant(p.nodeServiceGrants.dir, ctr.GetId())
	if err != nil || grant.Entry != nodeServiceEntry {
		t.Fatalf("ReadNodeServiceGrant = %+v, %v, want the volumed entry", grant, err)
	}
	if err := p.RemoveContainer(t.Context(), pod, ctr); err != nil {
		t.Fatal(err)
	}
	if grant, err := ReadNodeServiceGrant(p.nodeServiceGrants.dir, ctr.GetId()); err != nil || grant.Granted() {
		t.Fatalf("the removed container kept the grant %+v, %v", grant, err)
	}
}

// A retiring set admits its node service until its deadline, so a crashed node
// service starts again, and nothing past it.
func TestNodeServiceEndsWithItsSet(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		deadline time.Duration
		want     imageVerdict
	}{
		{name: "the deadline ahead", deadline: time.Hour, want: verdictAllow},
		{name: "the deadline past", deadline: -time.Hour, want: verdictDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			retire := &allowlist.Retirement{Deadline: allowlist.Deadline{
				Time: time.Now().Add(tc.deadline).UTC().Truncate(time.Second),
			}}
			p := nodeServicePlugin(t, retire)
			pod := nodeServicePod(testSandboxID, testPodUID)
			if verdict, reason := admitNodeService(t, p, pod, nodeServiceLaunch(pod)); verdict != tc.want {
				t.Fatalf("verdict = %d %q, want %d", verdict, reason, tc.want)
			}
		})
	}
}

// A restarted enforcer reads the node services it recorded for the containers
// containerd is already running, so the node's one pod keeps them, and a pod
// that is gone holds nothing.
func TestARestartKeepsTheNodeServiceWithItsPod(t *testing.T) {
	t.Parallel()
	p := nodeServicePlugin(t, nil)
	running := nodeServicePod(testSandboxID, testPodUID)
	existing := nodeServiceLaunch(running)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{running}, []*api.Container{existing}); err != nil {
		t.Fatal(err)
	}
	replacement := nodeServicePod("def456sandbox", "66666666-7777-8888-9999-000000000000")
	verdict, reason := admitNodeService(t, p, replacement, nodeServiceLaunch(replacement))
	if verdict != verdictDeny || !strings.Contains(reason, "one pod on the node") {
		t.Fatalf("verdict = %d %q, want a refusal naming the rule", verdict, reason)
	}
	if err := p.RemovePodSandbox(t.Context(), running); err != nil {
		t.Fatal(err)
	}
	if verdict, reason := admitNodeService(t, p, replacement, nodeServiceLaunch(replacement)); verdict != verdictAllow {
		t.Fatalf("the replacement was refused once the first pod was gone: %d %q", verdict, reason)
	}
}

// An enforcer that restarts after the node service crashed once leaves the
// replacement running beside its stopped predecessor.
func TestARestartKeepsTheNodeServiceThatReplacedAStoppedOne(t *testing.T) {
	t.Parallel()
	p := nodeServicePlugin(t, nil)
	p.cfg.Policy.EnforceExisting = true
	var killed []string
	p.containerd = &fakeContainerd{stop: func(_ context.Context, containerID string) error {
		killed = append(killed, containerID)
		return nil
	}}
	pod := nodeServicePod(testSandboxID, testPodUID)
	crashed := nodeServiceLaunch(pod)
	crashed.State = api.ContainerState_CONTAINER_STOPPED
	replacement := nodeServiceRelaunch(pod)
	replacement.State = api.ContainerState_CONTAINER_RUNNING
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{crashed, replacement}); err != nil {
		t.Fatal(err)
	}
	p.KillRevoked(t.Context())
	if slices.Contains(killed, replacement.Id) {
		t.Fatalf("killed %v, want the running node service kept", killed)
	}
}

// The mark is what excuses the privilege: the same launch under a set entry
// that does not carry it is held to the host-privilege rules.
func TestOnlyTheNodeServiceMarkExcusesThePrivilege(t *testing.T) {
	t.Parallel()
	document := nodeServiceDocument(t, nil)
	set := document.Components[nodeServiceSet]
	entry := set.Entries[nodeServiceEntry]
	entry.NodeService = false
	set.Entries[nodeServiceEntry] = entry
	document.Components[nodeServiceSet] = set

	p := nodeServicePluginWith(t, document)
	pod := nodeServicePod(testSandboxID, testPodUID)
	verdict, reason := admitNodeService(t, p, pod, nodeServiceLaunch(pod))
	if verdict != verdictDeny || !strings.Contains(reason, "host privilege") {
		t.Fatalf("verdict = %d %q, want a host-privilege refusal", verdict, reason)
	}
}

// A pod CVM admits no node service: a launch a node-service entry pins is held
// to the host-privilege rules, and admission records no grant for the floor.
func TestAPodCVMAdmitsNoNodeService(t *testing.T) {
	t.Parallel()
	p := nodeServicePlugin(t, nil)
	pod := nodeServicePod(testSandboxID, testPodUID)
	p.cfg.Allowlist.NodeTCB = false
	p.cfg.Pod = &podConfig{
		UID:       pod.GetUid(),
		Namespace: pod.GetNamespace(),
		Name:      pod.GetName(),
		Images:    map[string]string{nodeServiceEntry: pushDigestB},
	}
	ctr := nodeServiceLaunch(pod)
	if verdict, reason := admitNodeService(t, p, pod, ctr); verdict != verdictDeny || !strings.Contains(reason, "host privilege") {
		t.Fatalf("verdict = %d %q, want a host-privilege refusal", verdict, reason)
	}
	req := &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: ctr}
	if err := p.ValidateContainerAdjustment(t.Context(), req); err != nil {
		t.Fatalf("validation refused the launch: %v", err)
	}
	if grant, err := ReadNodeServiceGrant(p.nodeServiceGrants.dir, ctr.GetId()); err != nil || grant.Granted() {
		t.Fatalf("ReadNodeServiceGrant = %+v, %v, want no grant", grant, err)
	}
}

// The node-service rules are host-privilege rules: under audit mode or an
// audited sandbox policy a refused create is admitted with no grant, and with
// the sandbox policy off they do not refuse at all. That holds before the
// enforcer has recorded the node service already running, as after. A refused
// create leaves no start record.
func TestNodeServiceRefusalFollowsThePolicyModes(t *testing.T) {
	t.Parallel()
	running := nodeServicePod(testSandboxID, testPodUID)
	recorded := func(t *testing.T, p *plugin) {
		if verdict, reason := admitNodeService(t, p, running, nodeServiceLaunch(running)); verdict != verdictAllow {
			t.Fatalf("the node's one node service was refused: %d %q", verdict, reason)
		}
	}
	awaitingRecovery := func(t *testing.T, p *plugin) {
		p.ready.Store(false)
		if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{running}, []*api.Container{nodeServiceLaunch(running)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		mode    string
		sandbox sandboxMode
		refused bool
	}{
		{name: "enforced", mode: ModeFailClosed, sandbox: SandboxEnforce, refused: true},
		{name: "audit mode", mode: ModeAudit, sandbox: SandboxEnforce},
		{name: "sandbox audit", mode: ModeFailClosed, sandbox: SandboxAudit},
		{name: "sandbox off", mode: ModeFailClosed, sandbox: SandboxOff},
	} {
		for _, holder := range []struct {
			name  string
			setUp func(*testing.T, *plugin)
		}{
			{name: "recorded", setUp: recorded},
			{name: "awaiting recovery", setUp: awaitingRecovery},
		} {
			t.Run(tc.name+"/"+holder.name, func(t *testing.T) {
				p := nodeServicePlugin(t, nil)
				p.startRecords = newStartRecords(filepath.Join(t.TempDir(), "starts"))
				holder.setUp(t, p)
				p.cfg.Policy.Mode = tc.mode
				p.cfg.Policy.Sandbox = tc.sandbox
				second := nodeServicePod("def456sandbox", "66666666-7777-8888-9999-000000000000")
				ctr := nodeServiceLaunch(second)
				ctr.Id = "2" + nodeServiceContainerID[1:]

				err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: second, Container: ctr})
				if refused := err != nil; refused != tc.refused {
					t.Fatalf("validation = %v, want refused %v", err, tc.refused)
				}
				if grant, err := ReadNodeServiceGrant(p.nodeServiceGrants.dir, ctr.GetId()); err != nil || grant.Granted() {
					t.Fatalf("ReadNodeServiceGrant = %+v, %v, want no grant", grant, err)
				}
				if got := StartRecorded(p.startRecords.dir, ctr.GetId()); got == tc.refused {
					t.Fatalf("StartRecorded = %t, want %t", got, !tc.refused)
				}
			})
		}
	}
}

// An audited sandbox policy admits a second node-service pod at its start and
// holds it to the host-privilege rules, which it audits too.
func TestSandboxAuditAdmitsASecondNodeServiceAtItsStart(t *testing.T) {
	t.Parallel()
	p := nodeServicePlugin(t, nil)
	running := nodeServicePod(testSandboxID, testPodUID)
	if verdict, reason := admitNodeService(t, p, running, nodeServiceLaunch(running)); verdict != verdictAllow {
		t.Fatalf("the node's one node service was refused: %d %q", verdict, reason)
	}
	p.cfg.Policy.Sandbox = SandboxAudit
	second := nodeServicePod("def456sandbox", "66666666-7777-8888-9999-000000000000")
	ctr := nodeServiceLaunch(second)
	ctr.Id = "2" + nodeServiceContainerID[1:]
	if verdict, reason := admitNodeService(t, p, second, ctr); verdict == verdictDeny {
		t.Fatalf("verdict = %d %q, want the start admitted", verdict, reason)
	}
}
