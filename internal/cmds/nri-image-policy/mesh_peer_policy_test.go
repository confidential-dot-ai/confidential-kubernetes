package nriimagepolicy

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/podmesh"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

func TestMeshPeerRequirementCannotBeRemovedOrReplaced(t *testing.T) {
	state := &protectedPod{}
	mesh := gatedContainer{role: allowlist.RoleMesh, digest: "digest", argv: []string{"mesh"}, peerWorkloads: "worker"}
	state.recordLaunch(mesh)
	for _, value := range []string{"", "other", "worker,other"} {
		replacement := mesh
		replacement.peerWorkloads = value
		if state.admittedBefore(replacement) {
			t.Errorf("weaker replacement %q was treated as the same launch", value)
		}
		if err := state.requirePeerWorkloads(replacement); err == nil {
			t.Errorf("mesh policy changed to %q without rejection", value)
		}
	}
	for _, tc := range []struct {
		value   string
		allowed bool
	}{
		{value: "worker", allowed: true},
		{value: "other"},
	} {
		err := state.requirePeerWorkloads(gatedContainer{peerWorkloads: tc.value})
		if (err == nil) != tc.allowed {
			t.Errorf("application policy %q: %v", tc.value, err)
		}
	}
	if err := (&protectedPod{}).requirePeerWorkloads(gatedContainer{peerWorkloads: "worker"}); err == nil {
		t.Fatal("application admitted before its required endpoint")
	}
}

func TestFinalMeshEnvironmentCannotDowngradeValidatedRequirement(t *testing.T) {
	pod := meshPod("default", "pod", testNetNS)
	gate, state := gateWithPod(pod)
	state.recordLaunch(gatedContainer{role: allowlist.RoleMesh, peerWorkloads: "worker"})
	p := newTestPlugin(&config{Allowlist: allowlistConfig{Base: roleBase(t, pushDigestA, allowlist.RoleMesh, []string{"mesh"})}})
	p.mesh = gate
	endpoint := makeCtrWithImageArgs(pod.GetId(), "mesh", "registry/repo@"+pushDigestA, []string{"mesh"})
	for _, env := range [][]string{nil, {workloadclaims.MeshPeerWorkloadsEnv + "="}, {workloadclaims.MeshPeerWorkloadsEnv + "=other"}} {
		endpoint.Env = env
		if _, err := p.cvm().gateStart(t.Context(), pod, endpoint, "registry/repo@"+pushDigestA); err == nil {
			t.Fatalf("post-validation environment %v downgraded the endpoint", env)
		}
	}
	endpoint.Env = []string{workloadclaims.MeshPeerWorkloadsEnv + "=worker"}
	if _, err := p.cvm().gateStart(t.Context(), pod, endpoint, "registry/repo@"+pushDigestA); err != nil {
		t.Fatal(err)
	}
}

func TestPeerRequirementWithoutGateStateRefusesStart(t *testing.T) {
	pod := meshPod("default", "pod", testNetNS)
	p := newTestPlugin(&config{Allowlist: allowlistConfig{Base: roleBase(t, pushDigestA, allowlist.RoleMesh, []string{"mesh"})}})
	p.mesh = newMeshGate(*meshRoles(), discardLogger())
	app := makeCtrWithImageArgs(pod.GetId(), "app", "registry/repo@"+pushDigestB, []string{"app"})
	if _, err := p.cvm().gateStart(t.Context(), pod, app, "registry/repo@"+pushDigestB); err != nil {
		t.Fatalf("gateStart without a peer requirement = %v, want nil", err)
	}
	app.Env = []string{workloadclaims.MeshPeerWorkloadsEnv + "=worker"}
	if _, err := p.cvm().gateStart(t.Context(), pod, app, "registry/repo@"+pushDigestB); err == nil {
		t.Fatal("an application requiring peers started on a pod the gate holds no state for")
	}
}

// CDI edits apply after validation, so the endpoint's validated environment
// could change under them.
func TestMeshEndpointRefusesDeferredCDIEdits(t *testing.T) {
	pod := meshPod("default", "pod", testNetNS)
	pod.Uid = "runtime-uid"
	source := kubeletRoot + "/pods/" + pod.Uid + "/volumes/" + emptyDirPlugin + "/" + podmesh.CertVolumeName
	declared := &api.Container{
		Id:           "mesh-id",
		PodSandboxId: pod.Id,
		Name:         workloadclaims.MeshContainerName,
		Args:         []string{"/c8s", "mesh"},
		Mounts:       []*api.Mount{readOnlyBind(source, podmesh.CertDir)},
	}
	base := roleBase(t, pushDigestB, allowlist.RoleMesh, []string{"/c8s", "mesh"})
	p, _ := newCachedPlugin(&config{
		Allowlist: allowlistConfig{Base: base},
		Policy:    policyConfig{Mode: ModeFailClosed},
	}, anyAllowlist(map[string]string{pushDigestB: "mesh"}))
	p.logger = slog.Default()
	p.mountStorage = fixedStorage(allowlist.MountMemory)
	gate := func(adjust *api.ContainerAdjustment) error {
		p.mesh = newMeshGate(*meshRoles(), discardLogger())
		req := &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: declared, Adjust: adjust}
		ctr, env := adjustedLaunchContainer(req)
		return p.admitMeshAdjustment(t.Context(), req, p.policy.current(), observedContainer{
			pod:      pod,
			ctr:      ctr,
			imageRef: "registry/repo@" + pushDigestB,
			env:      env,
			mounts:   p.adjustedMounts(t.Context(), req, ctr),
		})
	}
	const refusal = "cannot defer CDI edits"
	if err := gate(&api.ContainerAdjustment{}); err != nil && strings.Contains(err.Error(), refusal) {
		t.Fatalf("admitMeshAdjustment without CDI edits = %v", err)
	}
	cdi := &api.ContainerAdjustment{CDIDevices: []*api.CDIDevice{{Name: "vendor/device=gpu"}}}
	if err := gate(cdi); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Fatalf("admitMeshAdjustment with CDI edits = %v, want %q", err, refusal)
	}
}
