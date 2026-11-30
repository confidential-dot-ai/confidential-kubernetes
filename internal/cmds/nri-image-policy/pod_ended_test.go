package nriimagepolicy

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// An ended pod identity outlives the plugin that ended it: the next plugin of
// the boot reports it from the marker beside the boot gate's, and a node
// plugin, which has no pod, records nothing.
func TestEndedPodIdentityIsRetainedAcrossAPluginRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := gatedConfig(filepath.Join(dir, "registered"))
	cfg.Pod = &podConfig{UID: "assigned"}
	p := newTestPlugin(cfg)
	p.restorePodEnded()
	if p.podEnded.Load() {
		t.Fatal("a fresh boot reports an ended identity")
	}
	p.endPodIdentity(errors.New("plugin restarted"))
	if !p.podEnded.Load() {
		t.Fatal("ending the identity did not report it")
	}
	restarted := newTestPlugin(cfg)
	restarted.restorePodEnded()
	if !restarted.podEnded.Load() {
		t.Fatal("the next plugin of the boot forgot the ended identity")
	}
	node := newTestPlugin(gatedConfig(filepath.Join(t.TempDir(), "registered")))
	node.endPodIdentity(errors.New("no pod"))
	if marker := node.podEndedMarker(); marker != "" {
		t.Fatalf("a node plugin records an ended pod identity at %s", marker)
	}
}

// A restart recomputes each pod's component sets from the containers the
// inventory records for the sandbox again, so a deadline passing afterwards
// still ends the whole pod. The pod stays ended: the set that admitted its
// containers is out of force, so admission refuses them again.
func TestARestartRecomputesComponentSetMembership(t *testing.T) {
	taTime := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	deadline := taTime.Add(time.Hour)
	p, killed := componentSetPlugin(t, func() time.Time { return taTime }, componentBase(), retiringDocument(t, deadline))
	pod := meshPod("tenant", "inference-0", testNetNS)
	pod.Uid = "inference-0-uid"
	mesh := componentCtr(pod, "c8s-mesh", pushDigestA, meshArgv)
	app := runningCtr(pod, "app", pushDigestB)

	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{mesh, app}); err != nil {
		t.Fatal(err)
	}
	p.recheckRunning(t.Context())
	if len(*killed) != 0 {
		t.Fatalf("killed %v while the recovered pod's set was in force", *killed)
	}

	taTime = deadline
	if !p.policy.rebuildEndedSets() {
		t.Fatal("the retiring set stayed in force past its deadline")
	}
	p.recheckRunning(t.Context())
	if !slices.Contains(*killed, mesh.Id) || !slices.Contains(*killed, app.Id) {
		t.Fatalf("killed %v, want the whole recovered pod on the ended set", *killed)
	}
	if err := p.StartContainer(t.Context(), pod, mesh); err == nil {
		t.Fatal("a container of an ended pod started again")
	}
}

// An enforcer that restarts after the set ended binds the recovered containers
// no role, and its startup check alone still ends the pod: the served document
// declares its component container in the set that ended.
func TestARestartAfterItsSetEndedEndsThePod(t *testing.T) {
	deadline := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for name, startupCheck := range startupChecks {
		t.Run(name, func(t *testing.T) {
			p, killed := componentSetPlugin(t, func() time.Time { return deadline }, componentBase(), retiringDocument(t, deadline))
			assertTheStartupCheckEndsThePod(t, p, killed, startupCheck)
		})
	}
}

// A set removed while the enforcer was down leaves a recovered component
// container that the served document neither admits nor declares. The startup
// check cannot tell which sets the pod was on, so it ends the pod.
func TestARestartAfterItsSetWasRemovedEndsThePod(t *testing.T) {
	document := withoutTheMeshSet(t)
	for name, startupCheck := range startupChecks {
		t.Run(name, func(t *testing.T) {
			p, killed := componentSetPlugin(t, time.Now, componentBase(), document)
			assertTheStartupCheckEndsThePod(t, p, killed, startupCheck)
		})
	}
}

// An enforcer that restarts while the Trust Authority is out of reach judges
// what runs on its base allowlist alone, which tells no component set: it stops
// the containers the base does not admit and ends no pod. Once the document
// lands, the recovered pod beside the c8s-mesh no entry admits is ended, and the
// kubelet starting the tenant container again is refused.
func TestARestartOnTheBaseAllowlistEndsThePodOnceItsDocumentLands(t *testing.T) {
	document := withoutTheMeshSet(t)
	p, killed := componentSetPlugin(t, time.Now, componentBase(), document)
	// The base allowlist alone, as a failed first pull leaves it.
	p.policy = newPolicyStore(componentBase(), newTAClock(time.Now))
	deleted := make(chan *api.PodSandbox, 2)
	p.deletePod = func(_ context.Context, pod *api.PodSandbox) error {
		deleted <- pod
		return nil
	}
	pod := componentPod("inference-0")
	mesh := componentCtr(pod, "c8s-mesh", pushDigestA, meshArgv)
	app := runningCtr(pod, "app", pushDigestB)
	baseAdmitted := runningCtr(pod, "base", baseOnlyDigest)
	baseAdmitted.Id = "base-id"
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{mesh, app, baseAdmitted}); err != nil {
		t.Fatal(err)
	}
	if stopped := slices.Sorted(slices.Values(*killed)); !slices.Equal(stopped, []string{app.Id, mesh.Id}) {
		t.Fatalf("killed %v on the base allowlist, want each container it does not admit once", stopped)
	}

	target := nodeTarget{store: p.policy, recheckRunning: p.recheckRunning}
	if err := target.replace(t.Context(), document, 1); err != nil {
		t.Fatal(err)
	}

	if stopped := slices.Sorted(slices.Values(*killed)); !slices.Equal(stopped, []string{app.Id, baseAdmitted.Id, mesh.Id}) {
		t.Fatalf("killed %v once the document landed, want the rest of the recovered pod", stopped)
	}
	if ended := <-deleted; ended != pod {
		t.Fatalf("deleted %s/%s, want the recovered pod", ended.GetNamespace(), ended.GetName())
	}
	restarted := runningCtr(pod, "app", pushDigestB)
	restarted.Id = app.GetId() + "-restarted"
	if err := p.StartContainer(t.Context(), pod, restarted); err == nil {
		t.Fatal("the tenant container of a recovered pod beside a container no entry admits started again")
	}
}

// With enforce_existing off the startup check stops nothing, but a recovered
// pod beside a container no entry admits is still refused the kubelet starting
// its tenant container again.
func TestARestartWithoutEnforceExistingRefusesARecoveredPodsRestart(t *testing.T) {
	for name, startupCheck := range startupChecks {
		t.Run(name, func(t *testing.T) {
			p, killed := componentSetPlugin(t, time.Now, componentBase(), withoutTheMeshSet(t))
			p.cfg.Policy.EnforceExisting = false
			deleted := make(chan *api.PodSandbox, 1)
			p.deletePod = func(_ context.Context, pod *api.PodSandbox) error {
				deleted <- pod
				return nil
			}
			pod := componentPod("inference-0")
			mesh := componentCtr(pod, "c8s-mesh", pushDigestA, meshArgv)
			app := runningCtr(pod, "app", pushDigestB)

			startupCheck(t, p, []*api.PodSandbox{pod}, []*api.Container{mesh, app})

			if len(*killed) != 0 {
				t.Fatalf("killed %v with enforce_existing off", *killed)
			}
			restarted := runningCtr(pod, "app", pushDigestB)
			restarted.Id = app.GetId() + "-restarted"
			if err := p.StartContainer(t.Context(), pod, restarted); err == nil {
				t.Fatal("the tenant container of a recovered pod beside a container no entry admits started again")
			}
			select {
			case ended := <-deleted:
				t.Fatalf("deleted %s/%s with enforce_existing off", ended.GetNamespace(), ended.GetName())
			default:
			}
		})
	}
}

// The startup check never stops a platform pod: a recovered pod in an exempt
// namespace runs on beside a container no entry admits.
func TestTheStartupCheckLeavesAnExemptPodRunning(t *testing.T) {
	document := componentSetsDocument(t, map[string]string{pushDigestB: "app"}, nil)
	p, killed := componentSetPlugin(t, time.Now, componentBase(), document)
	p.cfg.Policy.ExemptNamespaces = []string{"kube-system"}
	pod := makePod("kube-system", "kube-proxy-0")
	unlisted := componentCtr(pod, "kube-proxy", pushDigestA, meshArgv)
	app := runningCtr(pod, "app", pushDigestB)

	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{unlisted, app}); err != nil {
		t.Fatal(err)
	}
	if len(*killed) != 0 {
		t.Fatalf("killed %v in an exempt namespace", *killed)
	}
}

// Audit mode refuses nothing: after a restart, a container of a recovered pod
// beside one no entry admits starts again.
func TestAuditModeAdmitsARestartInARecoveredPod(t *testing.T) {
	document := componentSetsDocument(t, map[string]string{pushDigestB: "app"}, nil)
	p, _ := componentSetPlugin(t, time.Now, componentBase(), document)
	p.cfg.Policy.Mode = ModeAudit
	pod := componentPod("inference-0")
	unlisted := componentCtr(pod, "c8s-mesh", pushDigestA, meshArgv)
	app := runningCtr(pod, "app", pushDigestB)

	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{unlisted, app}); err != nil {
		t.Fatal(err)
	}
	restarted := runningCtr(pod, "app", pushDigestB)
	restarted.Id = app.GetId() + "-restarted"
	if err := p.StartContainer(t.Context(), pod, restarted); err != nil {
		t.Fatalf("audit mode refused a restart: %v", err)
	}
}

// startupChecks run the startup check over a node's existing containers as a
// plugin ready at registration does, and as one that registered before it was
// ready does once it is.
var startupChecks = map[string]func(t *testing.T, p *plugin, pods []*api.PodSandbox, ctrs []*api.Container){
	"at registration": func(t *testing.T, p *plugin, pods []*api.PodSandbox, ctrs []*api.Container) {
		if _, err := p.Synchronize(t.Context(), pods, ctrs); err != nil {
			t.Fatal(err)
		}
	},
	"deferred": func(t *testing.T, p *plugin, pods []*api.PodSandbox, ctrs []*api.Container) {
		p.ready.Store(false)
		if _, err := p.Synchronize(t.Context(), pods, ctrs); err != nil {
			t.Fatal(err)
		}
		p.SetReady()
		p.RunDeferredCheck(t.Context())
	},
}

// assertTheStartupCheckEndsThePod recovers a pod running c8s-mesh beside the
// tenant's app, and wants startupCheck to stop both once, delete the Pod and
// refuse the kubelet starting app again.
func assertTheStartupCheckEndsThePod(
	t *testing.T,
	p *plugin,
	killed *[]string,
	startupCheck func(t *testing.T, p *plugin, pods []*api.PodSandbox, ctrs []*api.Container),
) {
	t.Helper()
	deleted := make(chan *api.PodSandbox, 2)
	p.deletePod = func(_ context.Context, pod *api.PodSandbox) error {
		deleted <- pod
		return nil
	}
	pod := componentPod("inference-0")
	mesh := componentCtr(pod, "c8s-mesh", pushDigestA, meshArgv)
	app := runningCtr(pod, "app", pushDigestB)

	startupCheck(t, p, []*api.PodSandbox{pod}, []*api.Container{mesh, app})

	stopped := slices.Sorted(slices.Values(*killed))
	if want := []string{app.Id, mesh.Id}; !slices.Equal(stopped, want) {
		t.Fatalf("killed %v, want each container of the pod off its sets once: %v", stopped, want)
	}
	if ended := <-deleted; ended != pod {
		t.Fatalf("deleted %s/%s, want the pod off its sets", ended.GetNamespace(), ended.GetName())
	}
	restarted := runningCtr(pod, "app", pushDigestB)
	restarted.Id = app.GetId() + "-restarted"
	if err := p.StartContainer(t.Context(), pod, restarted); err == nil {
		t.Fatal("the tenant container of a pod off its sets started again after a restart")
	}
}

// withoutTheMeshSet serves the tenant workload entry beside a set that does
// not declare the c8s-mesh launch of pushDigestA.
func withoutTheMeshSet(t *testing.T) *allowlist.Allowlist {
	t.Helper()
	return componentSetsDocument(t, map[string]string{pushDigestB: "app"}, map[string]allowlist.ComponentSet{
		"0.44.0": componentSet(nil, componentContainer(t, pushDigestC, allowlist.RoleMesh, meshArgv)),
	})
}

// retiringDocument serves one component set retiring at deadline, declaring a
// mesh container, beside the tenant workload entry.
func retiringDocument(t *testing.T, deadline time.Time) *allowlist.Allowlist {
	t.Helper()
	retiring := &allowlist.Retirement{Deadline: allowlist.Deadline{Time: deadline}}
	return componentSetsDocument(t, map[string]string{pushDigestB: "app"}, map[string]allowlist.ComponentSet{
		"0.43.0": componentSet(retiring, componentContainer(t, pushDigestA, allowlist.RoleMesh, meshArgv)),
	})
}
