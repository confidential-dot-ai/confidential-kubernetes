package nriimagepolicy

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/podmesh"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// An ended pod identity outlives the plugin that ended it: the next plugin of
// the boot reports it from the marker beside the boot gate's, and a node
// plugin, which has no pod, records nothing.
func TestEndedPodIdentityIsRetainedAcrossAPluginRestart(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestExpiredComponentSetRecoveryAfterUnretire(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		rebuild bool
	}{{"after rebuildEndedSets", true}, {"before rebuildEndedSets", false}} {
		t.Run(tc.name, func(t *testing.T) {
			taTime := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
			deadline := taTime.Add(time.Hour)
			pod := meshPod("tenant", "inference-0", testNetNS)
			pod.Uid = "inference-0-uid"
			p, procRoot := protectedMeshPlugin(t, func() time.Time { return taTime }, retiringDocument(t, deadline), pod)
			mesh := meshComponentCtr(pod, "c8s-mesh", pushDigestA, meshArgv, testMeshUID)

			taTime = deadline
			if tc.rebuild && !p.policy.rebuildEndedSets() {
				t.Fatal("retiring set stayed in force past its deadline")
			}
			req := &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: mesh}
			assertLiftableExpiredRefusal(t, p, pod, "c8s-mesh", p.ValidateContainerAdjustment(t.Context(), req))

			p.policy.apply(unretiredDocument(t), 2)
			assertMeshRecovers(t, p, procRoot, pod, mesh)
		})
	}
}

func TestExpiredComponentSetDoesNotMaskSandboxIntegrityRefusals(t *testing.T) {
	t.Parallel()
	deadline := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		arrange func(*plugin, *api.PodSandbox)
		wantErr string
	}{
		{"off-record sandbox after recovery", func(p *plugin, pod *api.PodSandbox) { delete(p.mesh.pods, pod.GetId()) }, "installed no packet protection"},
		{"existing sandbox refusal", func(p *plugin, pod *api.PodSandbox) { p.mesh.pods[pod.GetId()].refusal = errors.New("install failed") }, "refused for its life"},
		{"moved network namespace", func(p *plugin, pod *api.PodSandbox) { p.mesh.pods[pod.GetId()].netns.path = "/run/netns/cni-other" }, "moved"},
		{"moved kubernetes namespace", func(p *plugin, pod *api.PodSandbox) { p.mesh.pods[pod.GetId()].kubeNamespace = "other" }, "moved"},
		{"tampered live ruleset", func(p *plugin, _ *api.PodSandbox) {
			p.mesh.verify = func(podNamespace, meshPolicy, string, []exit) error { return errors.New("ruleset tampered") }
		}, "ruleset tampered"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pod := meshPod("tenant", "inference-0", testNetNS)
			pod.Uid = "inference-0-uid"
			p, _ := protectedMeshPlugin(t, func() time.Time { return deadline }, retiringDocument(t, deadline), pod)
			tc.arrange(p, pod)
			mesh := meshComponentCtr(pod, "c8s-mesh", pushDigestA, meshArgv, testMeshUID)
			err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: mesh})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateContainerAdjustment = %v, want %q", err, tc.wantErr)
			}
			if d := p.inventory.denied[pod.GetId()]; d.permanent == nil {
				t.Fatalf("tampered sandbox recorded no permanent denial: %+v", d)
			}
		})
	}
}

func TestExpiredComponentSetDoesNotMaskPodCVMMountViolation(t *testing.T) {
	t.Parallel()
	deadline := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	pod := meshPod("tenant", "assigned-pod", testNetNS)
	pod.Uid = "runtime-uid"
	p, _ := protectedMeshPlugin(t, func() time.Time { return deadline }, podCertRetiringDocument(t, deadline), pod)
	p.cfg.Pod = &podConfig{UID: "signed-uid", Namespace: pod.Namespace, Name: pod.Name, Images: map[string]string{"c8s-mesh": pushDigestA}}
	mesh := meshComponentCtr(pod, "c8s-mesh", pushDigestA, meshArgv, testMeshUID)
	mesh.Mounts = []*api.Mount{readOnlyBind(kubeletRoot+"/pods/"+pod.Uid+"/volumes/"+emptyDirPlugin+"/"+podmesh.CertVolumeName, podmesh.CertDir)}
	err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: mesh})
	if err == nil || !strings.Contains(err.Error(), "private credential volume") {
		t.Fatalf("ValidateContainerAdjustment = %v, want private credential volume refusal", err)
	}
	if d := p.inventory.denied[pod.GetId()]; d.permanent == nil || !p.podEnded.Load() {
		t.Fatalf("podCVM mount violation left identity intact: denial=%+v podEnded=%t", d, p.podEnded.Load())
	}
}

func TestExpiredComponentSetPreservesDeferVerity(t *testing.T) {
	t.Parallel()
	taTime := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	deadline := taTime.Add(time.Hour)
	retiring := &allowlist.Retirement{Deadline: allowlist.Deadline{Time: deadline}}
	pod := meshPod(routerNamespace, "c8s-router", testNetNS)
	pod.Uid = "router-uid"
	p, _ := protectedMeshPlugin(t, func() time.Time { return taTime }, routerFSVerityDocument(t, retiring), pod)
	p.mesh.pods[pod.GetId()].meshStarted = true
	p.mesh.policy.Roles = append(p.mesh.policy.Roles, roleBinding{Name: allowlist.RoleRouter, UID: testRouterUID})
	router := meshComponentCtr(pod, "c8s-router", pushDigestA, []string{"/usr/sbin/nginx"}, testRouterUID)
	router.Mounts = []*api.Mount{readOnlyBind(verityTestSource, verityTestDestination)}

	taTime = deadline
	if !p.policy.rebuildEndedSets() {
		t.Fatal("retiring set stayed in force past its deadline")
	}
	req := &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: router}
	assertLiftableExpiredRefusal(t, p, pod, "c8s-router", p.ValidateContainerAdjustment(t.Context(), req))
	p.policy.apply(routerFSVerityDocument(t, nil), 2)
	if err := p.ValidateContainerAdjustment(t.Context(), req); err != nil {
		t.Fatalf("ValidateContainerAdjustment after unretire = %v", err)
	}
}

func TestAuditModeAdmitsExpiredComponentSetCreation(t *testing.T) {
	t.Parallel()
	taTime := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	deadline := taTime.Add(time.Hour)
	p, _ := componentSetPlugin(t, func() time.Time { return taTime }, componentBase(), retiringDocument(t, deadline))
	p.cfg.Policy.Mode = ModeAudit
	pod := componentPod("inference-0")
	mesh := componentCtr(pod, "c8s-mesh", pushDigestA, meshArgv)

	taTime = deadline
	if err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: mesh}); err != nil {
		t.Fatalf("audit mode refused expired component set creation: %v", err)
	}
	if refusal := p.inventory.denial(pod.GetId()); refusal != nil {
		t.Fatalf("audit mode recorded denial %v", refusal)
	}
}

func TestAuditModeProtectedMeshPodRecoversAfterUnretire(t *testing.T) {
	t.Parallel()
	taTime := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	deadline := taTime.Add(time.Hour)
	pod := meshPod("tenant", "inference-0", testNetNS)
	pod.Uid = "inference-0-uid"
	p, procRoot := protectedMeshPlugin(t, func() time.Time { return taTime }, retiringDocument(t, deadline), pod)
	p.cfg.Policy.Mode = ModeAudit
	mesh := meshComponentCtr(pod, "c8s-mesh", pushDigestA, meshArgv, testMeshUID)

	taTime = deadline
	if !p.policy.rebuildEndedSets() {
		t.Fatal("retiring set stayed in force past its deadline")
	}
	req := &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: mesh}
	assertLiftableExpiredRefusal(t, p, pod, "c8s-mesh", p.ValidateContainerAdjustment(t.Context(), req))

	p.policy.apply(unretiredDocument(t), 2)
	assertMeshRecovers(t, p, procRoot, pod, mesh)

	tampered := meshPod("tenant", "tampered", testNetNS)
	tampered.Uid = "tampered-uid"
	p.policy.apply(retiringDocument(t, deadline), 3)
	err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: tampered, Container: meshComponentCtr(tampered, "c8s-mesh", pushDigestA, meshArgv, testMeshUID)})
	if err == nil || !strings.Contains(err.Error(), "installed no packet protection") || p.inventory.denied[tampered.GetId()].permanent == nil {
		t.Fatalf("audit mode off-record sandbox = %v, denial=%+v", err, p.inventory.denied[tampered.GetId()])
	}
}

func TestMeshAdjustmentUsesOneConsistentPolicySnapshot(t *testing.T) {
	t.Parallel()
	taTime := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	pod := meshPod("tenant", "inference-0", testNetNS)
	pod.Uid = "inference-0-uid"
	p, _ := protectedMeshPlugin(t, func() time.Time { return taTime }, unretiredDocument(t), pod)
	snap := p.policy.current()
	p.policy.apply(retiringDocument(t, taTime), 2)

	mesh := meshComponentCtr(pod, "c8s-mesh", pushDigestA, meshArgv, testMeshUID)
	req := &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: mesh}
	observed, err := p.observedAdjustment(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.admitMeshAdjustment(t.Context(), req, snap, observed); err != nil {
		t.Fatalf("admitMeshAdjustment with pre-refresh snapshot = %v, want admitted", err)
	}
	if refusal := p.inventory.denial(pod.GetId()); refusal != nil {
		t.Fatalf("denial = %v, want none", refusal)
	}
}

func TestProtectedSandboxReportedAsNonMeshIsRefusedForLife(t *testing.T) {
	t.Parallel()
	taTime := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		expired bool
		mutate  func(*api.PodSandbox)
	}{
		{"empty netns expired", true, func(p *api.PodSandbox) { p.Linux = nil }},
		{"exempt namespace expired", true, func(p *api.PodSandbox) { p.Namespace = "kube-system" }},
		{"empty netns active", false, func(p *api.PodSandbox) { p.Linux = nil }},
		{"exempt namespace active", false, func(p *api.PodSandbox) { p.Namespace = "kube-system" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := unretiredDocument(t)
			if tc.expired {
				doc = retiringDocument(t, taTime)
			}
			pod := meshPod("tenant", "inference-0", testNetNS)
			pod.Uid = "inference-0-uid"
			p, _ := protectedMeshPlugin(t, func() time.Time { return taTime }, doc, pod)
			reported := meshPod("tenant", "inference-0", testNetNS)
			reported.Uid = pod.Uid
			tc.mutate(reported)
			mesh := meshComponentCtr(reported, "c8s-mesh", pushDigestA, meshArgv, testMeshUID)
			err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: reported, Container: mesh})
			if err == nil || !strings.Contains(err.Error(), "moved") {
				t.Fatalf("ValidateContainerAdjustment = %v, want moved refusal", err)
			}
			if d := p.inventory.denied[pod.GetId()]; d.permanent == nil || p.mesh.pods[pod.GetId()].refusal == nil {
				t.Fatalf("expected permanent refusal: denial=%+v state=%+v", d, p.mesh.pods[pod.GetId()])
			}
		})
	}
}

func TestExpiredComponentSetFastPathSkipsActiveSets(t *testing.T) {
	t.Parallel()
	taTime := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	deadline := taTime.Add(time.Hour)
	p, _ := componentSetPlugin(t, func() time.Time { return taTime }, componentBase(), retiringDocument(t, deadline))
	resolves := 0
	p.containerd = &fakeContainerd{resolve: func(context.Context, string) (string, error) {
		resolves++
		return pushDigestA, nil
	}}
	pod := componentPod("inference-0")
	ctr := componentCtr(pod, "c8s-mesh", pushDigestA, meshArgv)
	observed := observedContainer{
		pod:      pod,
		ctr:      ctr,
		imageRef: "registry/repo:tag",
		mounts:   p.observedMounts(t.Context(), pod, ctr),
		lookup:   p.digestLookup(t.Context(), "registry/repo:tag"),
	}

	if err := p.expiredComponentSetLaunch(t.Context(), p.policy.current(), observed); err != nil || resolves != 0 {
		t.Fatalf("before deadline: err=%v resolves=%d, want nil and 0", err, resolves)
	}
	taTime = deadline
	if err := p.expiredComponentSetLaunch(t.Context(), p.policy.current(), observed); err == nil || resolves != 1 {
		t.Fatalf("at deadline: err=%v resolves=%d, want refusal and 1", err, resolves)
	}
}

func TestExpiredHostNetworkNodeServiceRecoversAfterUnretire(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		rebuild bool
	}{{"after rebuildEndedSets", true}, {"before rebuildEndedSets", false}} {
		t.Run(tc.name, func(t *testing.T) {
			taTime := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
			deadline := taTime.Add(time.Hour)
			retiring := &allowlist.Retirement{Deadline: allowlist.Deadline{Time: deadline}}
			p := nodeServicePluginWith(t, nodeServiceDocument(t, retiring))
			p.policy = newPolicyStore(p.cfg.Allowlist.Base, newTAClock(func() time.Time { return taTime }))
			p.policy.apply(nodeServiceDocument(t, retiring), 1)
			pod := nodeServicePod(testSandboxID, testPodUID)
			ctr := nodeServiceLaunch(pod)
			req := &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: ctr}

			taTime = deadline
			if tc.rebuild && !p.policy.rebuildEndedSets() {
				t.Fatal("retiring node-service set stayed in force past its deadline")
			}
			assertLiftableExpiredRefusal(t, p, pod, nodeServiceEntry, p.ValidateContainerAdjustment(t.Context(), req))
			if grant, err := ReadNodeServiceGrant(p.nodeServiceGrants.dir, ctr.GetId()); err != nil || grant.Granted() {
				t.Fatalf("ReadNodeServiceGrant = %+v, %v, want no grant", grant, err)
			}
			p.policy.apply(nodeServiceDocument(t, nil), 2)
			assertNodeServiceRecovers(t, p, pod, ctr)
		})
	}
}

func assertNodeServiceRecovers(t *testing.T, p *plugin, pod *api.PodSandbox, ctr *api.Container) {
	t.Helper()
	if err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: ctr}); err != nil {
		t.Fatalf("ValidateContainerAdjustment after unretire = %v", err)
	}
	if grant, err := ReadNodeServiceGrant(p.nodeServiceGrants.dir, ctr.GetId()); err != nil || grant.Entry != nodeServiceEntry {
		t.Fatalf("ReadNodeServiceGrant = %+v, %v, want %q", grant, err, nodeServiceEntry)
	}
	if err := p.StartContainer(t.Context(), pod, ctr); err != nil {
		t.Fatalf("StartContainer after unretire = %v", err)
	}
	if refusal := p.inventory.denial(pod.GetId()); refusal != nil {
		t.Fatalf("denial = %v, want lifted", refusal)
	}
}

func meshComponentCtr(pod *api.PodSandbox, name, digest string, argv []string, uid uint32) *api.Container {
	ctr := componentCtr(pod, name, digest, argv)
	ctr.Id = cidGetCert
	ctr.User = &api.User{Uid: uid}
	ctr.Linux = &api.LinuxContainer{Namespaces: []*api.LinuxNamespace{{Type: pidNamespace}}}
	return ctr
}

func protectedMeshPlugin(t *testing.T, now func() time.Time, document *allowlist.Allowlist, pod *api.PodSandbox) (*plugin, string) {
	t.Helper()
	p, _ := componentSetPlugin(t, now, componentBase(), document)
	procRoot := t.TempDir()
	p.inventory = newAdmissionInventory(procRoot)
	p.inventory.recordSandbox(pod.GetId())
	gate, _ := gateWithPod(pod)
	gate.verify = func(podNamespace, meshPolicy, string, []exit) error { return nil }
	gate.noteRecovered()
	p.mesh = gate
	return p, procRoot
}

func assertLiftableExpiredRefusal(t *testing.T, p *plugin, pod *api.PodSandbox, ctrName string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "no component set in force") || strings.Contains(err.Error(), "mesh gate") {
		t.Fatalf("ValidateContainerAdjustment = %v, want expired component set refusal", err)
	}
	denial := p.inventory.denied[pod.GetId()]
	if denial.permanent != nil || denial.creations[ctrName] == nil {
		t.Fatalf("denial = %+v, want liftable creation denial for %s", denial, ctrName)
	}
}

func assertMeshRecovers(t *testing.T, p *plugin, procRoot string, pod *api.PodSandbox, mesh *api.Container) {
	t.Helper()
	if err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: mesh}); err != nil {
		t.Fatalf("ValidateContainerAdjustment after unretire = %v", err)
	}
	if err := p.StartContainer(t.Context(), pod, mesh); err != nil {
		t.Fatalf("StartContainer after unretire = %v", err)
	}
	if refusal := p.inventory.denial(pod.GetId()); refusal != nil {
		t.Fatalf("denial = %v, want lifted", refusal)
	}
	writeCgroup(t, procRoot, 4242, mesh.GetId())
	caller, err := p.SandboxForPeer(workloadclaims.PeerForPID(4242))
	if err != nil || caller.SandboxID != pod.GetId() || caller.Refusal != nil {
		t.Fatalf("SandboxForPeer = %+v, %v, want verified sandbox", caller, err)
	}
}

func unretiredDocument(t *testing.T) *allowlist.Allowlist {
	t.Helper()
	return componentSetsDocument(t, map[string]string{pushDigestB: "app"}, map[string]allowlist.ComponentSet{
		"0.43.0": componentSet(nil, componentContainer(t, pushDigestA, allowlist.RoleMesh, meshArgv)),
	})
}

func podCertRetiringDocument(t *testing.T, deadline time.Time) *allowlist.Allowlist {
	t.Helper()
	mesh := componentContainer(t, pushDigestA, allowlist.RoleMesh, meshArgv)
	mesh.Mounts = allowlist.MountPolicy{Policy: allowlist.PolicyExact, Rules: []allowlist.MountRule{{Destination: podmesh.CertDir, Kind: allowlist.MountEmptyDir, Source: podmesh.CertVolumeName}}}
	return componentDocument(t, &allowlist.Retirement{Deadline: allowlist.Deadline{Time: deadline}}, mesh)
}

func routerFSVerityDocument(t *testing.T, retire *allowlist.Retirement) *allowlist.Allowlist {
	t.Helper()
	router := allowlist.Container{
		Digest:  mustDigest(t, pushDigestA),
		Role:    allowlist.RoleRouter,
		Command: allowlist.ArgvPolicy{Policy: allowlist.PolicyExact, Argv: []string{"/usr/sbin/nginx"}},
		Args:    allowlist.ArgvPolicy{Policy: allowlist.PolicyAny},
		Mounts:  allowlist.MountPolicy{Policy: allowlist.PolicyExact, Rules: []allowlist.MountRule{{Destination: verityTestDestination, Kind: allowlist.MountFSVerityFile, Source: verityTestSource, ReadOnly: true, VerityDigest: testVerityDigest}}},
	}
	return componentDocument(t, retire, router)
}
