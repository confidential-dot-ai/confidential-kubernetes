package nriimagepolicy

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// A pod's component sets are computed where they are needed, from the
// containers the inventory records for its sandbox: the sets in force that
// admit every container a c8s component role was bound to
// (workloadclaims.ComponentSets). A restart recovers the membership with the
// containers, except for a container of a set the document no longer holds:
// recovered with no role, it is told apart only by no entry admitting it.

// admitOnComponentSets refuses a start the component sets in force forbid: the
// pod's recorded component containers and the starting one must run on one set
// in force. Audit mode logs the refusal and admits the start.
func (p *plugin) admitOnComponentSets(ctx context.Context, cfg *config, pod *api.PodSandbox, ctr *api.Container, imageRef string) error {
	recorded, err := p.recordedContainers(pod.GetId())
	if err != nil {
		// A sandbox that admitted a container with no resolved digest holds no
		// identity; the starting container is judged on its own.
		p.logger.Warn("judging a start against the component sets in force on its own launch",
			"namespace", pod.GetNamespace(), "pod", pod.GetName(), "container", ctr.GetName(), "error", err)
		recorded = nil
	}
	launch := p.observedLaunch(ctx, p.observeContainer(ctx, pod, ctr, imageRef))
	refusal := p.componentSetRefusal(pod.GetId(), append(recorded, p.sandboxContainer(launch)))
	if refusal != nil && cfg.Policy.Mode == ModeAudit {
		p.logger.Warn("audit mode: admitting a start the component sets in force refuse",
			"namespace", pod.GetNamespace(), "pod", pod.GetName(), "container", ctr.GetName(), "error", refusal)
		return nil
	}
	return refusal
}

// componentSetRefusal is why the containers of one sandbox may not run on the
// component sets the applied document holds in force at the Trust Authority's
// time, and nil when they may. A pod off its sets is refused every start, its
// tenant containers included, and the component containers of one pod must
// share a set, so no pod mixes two releases' components — a set's beside the
// measured base's included.
func (p *plugin) componentSetRefusal(sandboxID string, containers []workloadclaims.SandboxContainer) error {
	snap := p.policy.current()
	if snap == nil || snap.pulled == nil {
		return nil
	}
	now := p.policy.clock.now()
	recovered := p.recoveredPod(sandboxID)
	for _, c := range containers {
		if p.offItsSets(snap.pulled, c, now) {
			return expiredComponentSetError(c.Digest)
		}
		if recovered && !p.admittedByAnEntry(snap, c) {
			return fmt.Errorf("this pod ran before the enforcer connected and no entry in force admits its container %s, which may be a component of a set the document no longer holds", c.Digest)
		}
	}
	if _, err := workloadclaims.ComponentSets(snap.pulled, containers, now); err != nil {
		return fmt.Errorf("%w: %s", err, setsPerComponent(snap.pulled, containers, now))
	}
	return nil
}

// recordRecoveredPod notes a pod the startup check found running, where
// admission enforces.
func (p *plugin) recordRecoveredPod(pod *api.PodSandbox) {
	if p.inventory == nil || pod == nil || !p.admissionEnforcesOn(pod) {
		return
	}
	p.inventory.recordRecoveredPod(pod.GetId())
}

// admissionEnforcesOn reports whether a refusal stops the pod's containers:
// outside audit mode and the exempt namespaces.
func (p *plugin) admissionEnforcesOn(pod *api.PodSandbox) bool {
	return p.cfg.Policy.Mode != ModeAudit && !p.cfg.isExemptNamespace(pod.GetNamespace())
}

// recoveredPod reports whether the sandbox's pod ran before this enforcer
// connected.
func (p *plugin) recoveredPod(sandboxID string) bool {
	return p.inventory != nil && p.inventory.recoveredPod(sandboxID)
}

// admittedByAnEntry reports whether the measured base or an entry snap holds
// in force admits the container. A file bind recorded without provenance is
// judged on its source alone: the check of each running container stays the
// judge of its fs-verity digest.
func (p *plugin) admittedByAnEntry(snap *policySnapshot, c workloadclaims.SandboxContainer) bool {
	var unmeasured []string
	for _, m := range c.Mounts {
		if unprovenFileBind(m) {
			unmeasured = append(unmeasured, m.Destination)
		}
	}
	launch := c.Running().DeferVerity(unmeasured...)
	return p.policy.baseAdmits(launch, launchFinal) || snap.admits(launch, launchFinal)
}

func expiredComponentSetError(digest string) error {
	return fmt.Errorf("no component set in force admits this pod's component container %s", digest)
}

func hasEndedComponentSet(served *allowlist.Allowlist, now time.Time) bool {
	for _, set := range served.Components {
		if !set.InForce(now) {
			return true
		}
	}
	return false
}

func (p *plugin) expiredComponentSetLaunch(ctx context.Context, snap *policySnapshot, observed observedContainer) error {
	if snap == nil || snap.pulled == nil {
		return nil
	}
	now := p.policy.clock.now()
	if !hasEndedComponentSet(snap.pulled, now) {
		return nil
	}
	launch := p.observedLaunch(ctx, observed)
	if !p.launchOffItsSets(snap.pulled, launch, now) {
		return nil
	}
	return expiredComponentSetError(launch.Digest)
}

func (p *plugin) expiredComponentSetRefusal(ctx context.Context, cfg *config, snap *policySnapshot, observed observedContainer) error {
	refusal := p.expiredComponentSetLaunch(ctx, snap, observed)
	if refusal != nil && cfg.Policy.Mode == ModeAudit {
		p.logger.Warn("audit mode: admitting a creation the component sets in force refuse",
			"namespace", observed.pod.GetNamespace(), "pod", observed.pod.GetName(), "container", observed.ctr.GetName(), "error", refusal)
		return nil
	}
	return refusal
}

// offItsSets reports whether this container of the pod is a c8s component no
// component set in force admits: it was admitted under a role, or the served
// document declares its launch in a set of its own. The second case carries a
// restart, whose recovered containers take their role from the current index
// and so hold none. A role the measured base binds needs no set: an older
// worker image's components are judged as before.
func (p *plugin) offItsSets(served *allowlist.Allowlist, c workloadclaims.SandboxContainer, now time.Time) bool {
	return p.offComponentSets(served, c.Running(), c.Role, now)
}

func (p *plugin) launchOffItsSets(served *allowlist.Allowlist, launch allowlist.RunningContainer, now time.Time) bool {
	return p.offComponentSets(served, launch, "", now)
}

func (p *plugin) offComponentSets(served *allowlist.Allowlist, launch allowlist.RunningContainer, recordedRole string, now time.Time) bool {
	if p.policy.baseBindsRole(launch) || len(served.SetsAdmitting(launch, now)) > 0 {
		return false
	}
	return recordedRole != "" || len(served.SetsDeclaring(launch)) > 0
}

// setsPerComponent names the sets in force admitting each of the pod's
// component containers, so a refusal says which releases it would mix.
func setsPerComponent(served *allowlist.Allowlist, containers []workloadclaims.SandboxContainer, now time.Time) string {
	var named []string
	for _, c := range containers {
		if c.Role == "" {
			continue
		}
		named = append(named, c.Role+" on "+setVersions(served.SetsAdmitting(c.Running(), now)))
	}
	return strings.Join(named, ", ")
}

// setVersions names sets for a refusal or a log line.
func setVersions(refs []allowlist.SetRef) string {
	if len(refs) == 0 {
		return "no component set"
	}
	versions := make([]string, len(refs))
	for i, ref := range refs {
		versions[i] = ref.Version
	}
	return "component set " + strings.Join(versions, ", ")
}
