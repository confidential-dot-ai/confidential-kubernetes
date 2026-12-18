package nriimagepolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/containerd/nri/pkg/api"
	"google.golang.org/protobuf/proto"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// ValidateContainerAdjustment runs after all create-time plugins. Unlike a
// StartContainer notification, a failed/disconnected validator rejects creation.
// Together with containerd's required_plugins configuration this prevents a
// plugin disconnect between creation and start from bypassing launch admission.
//
// The container has no root to measure yet, so an fsVerityFile rule is judged
// on its source and read-only mode alone; the start check decides the digest.
// The runtime skips that check while this plugin is disconnected, and a
// runtime that predates the NRI failure policy also skips it when this plugin
// does not answer in time, so the runtime wrapper starts every container
// validated here only once that check admitted it (startrecords.go).
func (p *plugin) ValidateContainerAdjustment(ctx context.Context, req *api.ValidateContainerAdjustmentRequest) error {
	defer p.cvm().lockAdmission()()
	if err := p.cvm().refuseLapsedRuntime(); err != nil {
		return err
	}
	if req.GetContainer() == nil || req.GetPod() == nil {
		return fmt.Errorf("missing container or sandbox in NRI validation")
	}
	if err := refuseSourceEdit(req.GetAdjust()); err != nil {
		return p.denyContainerCreation(req.GetPod().GetId(), req.GetContainer().GetName(), err)
	}
	observed, err := p.observedAdjustment(ctx, req)
	if err != nil {
		return p.denyContainerCreation(req.GetPod().GetId(), req.GetContainer().GetName(), err)
	}
	snap := p.policy.current()
	if err := p.admitAdjustment(ctx, req, snap, observed); err != nil {
		return err
	}
	return p.recordValidatedCreate(ctx, snap, observed)
}

func (p *plugin) observedAdjustment(ctx context.Context, req *api.ValidateContainerAdjustmentRequest) (observedContainer, error) {
	ctr, env := adjustedLaunchContainer(req)
	imageRef, err := p.cvm().imageOf(req.GetPod(), ctr)
	if err != nil {
		return observedContainer{}, err
	}
	mounts := p.adjustedMounts(ctx, req, ctr)
	return observedContainer{
		pod:         req.GetPod(),
		ctr:         ctr,
		imageRef:    imageRef,
		env:         env,
		mounts:      mounts,
		deferVerity: bindDestinations(mounts),
		lookup:      p.digestLookup(ctx, imageRef),
	}, nil
}

func (p *plugin) admitAdjustment(ctx context.Context, req *api.ValidateContainerAdjustmentRequest, snap *policySnapshot, observed observedContainer) error {
	pod, ctr := observed.pod, observed.ctr
	if p.mesh.gates(pod) {
		if err := p.admitMeshAdjustment(ctx, req, snap, observed); err != nil {
			return err
		}
	} else {
		if err := p.unpinnedStaticPod(ctx, p.cfg, observed); err != nil {
			return p.denyContainerCreation(pod.GetId(), ctr.GetName(), err)
		}
		if err := p.expiredComponentSetRefusal(ctx, p.cfg, snap, observed); err != nil {
			return p.denyContainerCreation(pod.GetId(), ctr.GetName(), err)
		}
	}
	return p.admitContainerPolicy(ctx, snap, observed)
}

func (p *plugin) admitContainerPolicy(ctx context.Context, snap *policySnapshot, observed observedContainer) error {
	pod, ctr := observed.pod, observed.ctr
	verdict, reason := p.checkContainerObserved(ctx, p.cfg, snap, observed, launchFinal)
	if verdict == verdictDeny && p.cfg.Policy.Mode != ModeAudit {
		return p.denyContainerCreation(pod.GetId(), ctr.GetName(), fmt.Errorf("%s", reason))
	}
	if err := p.noteNodeService(ctx, p.cfg, snap, observed); err != nil {
		if errors.Is(err, errNodeServiceAwaitsRecovery) {
			return err
		}
		return p.denyContainerCreation(pod.GetId(), ctr.GetName(), err)
	}
	return nil
}

func (p *plugin) admitMeshAdjustment(ctx context.Context, req *api.ValidateContainerAdjustmentRequest, snap *policySnapshot, observed observedContainer) error {
	pod, ctr := observed.pod, observed.ctr
	launch, declared := p.meshLaunch(ctx, req, observed)
	role, err := p.cvm().adjustmentRole(snap, pod, ctr, launch, declared, observed.mounts)
	if err != nil {
		return p.denyContainer(pod.GetId(), err)
	}
	if err := p.expiredComponentSetLaunch(ctx, snap, observed); err != nil {
		if sandboxErr := p.mesh.verifySandbox(pod, ctr); sandboxErr != nil {
			return p.denyMeshGate(pod, sandboxErr)
		}
		return p.denyContainerCreation(pod.GetId(), ctr.GetName(), err)
	}
	if err := p.admitGatedContainer(req, snap, observed, launch, declared, role); err != nil {
		return p.denyMeshGate(pod, err)
	}
	return nil
}

func (p *plugin) denyMeshGate(pod *api.PodSandbox, err error) error {
	if errors.Is(err, errSandboxOffRecord) && !p.mesh.recoveryDone() {
		return err
	}
	return p.denyContainer(pod.GetId(), err)
}

func (p *plugin) recordValidatedCreate(ctx context.Context, snap *policySnapshot, observed observedContainer) error {
	// INVARIANT: the last check that can refuse, so a refused create leaves
	// no record.
	if err := p.holdStart(observed.ctr); err != nil {
		return p.denyContainerCreation(observed.pod.GetId(), observed.ctr.GetName(), fmt.Errorf("record that the start waits on the start check: %w", err))
	}
	p.noteCapabilityGrant(ctx, p.cfg, snap, observed)
	return nil
}

var errNodeServiceAwaitsRecovery = errors.New("a node service starts once this enforcer has recorded the containers that ran before it started")

// nodeServiceAtValidation is nodeServiceOf, refused while the startup check
// awaits recovery.
func (p *plugin) nodeServiceAtValidation(ctx context.Context, snap *policySnapshot, observed observedContainer) (allowlist.NodeServiceRef, error) {
	if refusal := p.nodeServiceRecoveryRefusal(ctx, snap, observed); refusal != nil {
		return allowlist.NodeServiceRef{}, refusal
	}
	return p.nodeServiceOf(ctx, snap, observed)
}

// nodeServiceRecoveryRefusal refuses a node-service launch arriving before the
// startup check has recorded the containers that ran before this enforcer
// connected, one of which may hold the entry.
func (p *plugin) nodeServiceRecoveryRefusal(ctx context.Context, snap *policySnapshot, observed observedContainer) error {
	if p.inventoryAwaitsRecovery() && p.isNodeServiceLaunch(ctx, snap, observed) {
		return errNodeServiceAwaitsRecovery
	}
	return nil
}

func (p *plugin) isNodeServiceLaunch(ctx context.Context, snap *policySnapshot, observed observedContainer) bool {
	if !p.admitsNodeServices(snap) {
		return false
	}
	_, isNodeService := p.policy.nodeServiceOf(snap, p.observedLaunch(ctx, observed))
	return isNodeService
}

func (p *plugin) inventoryAwaitsRecovery() bool {
	return p.inventory != nil && p.inventory.awaitingRecovery()
}

// noteCapabilityGrant records what the allowlists declare for this launch, for
// the runtime wrapper to hold the container's create to (capabilitygrants.go).
// The record belongs to this hook: a validator that does not answer fails the
// create, and the wrapper reads the record before the start check runs. It
// reads the digest and snapshot admission judged; with no allowlist nothing
// declares a capability, so it looks up no digest.
func (p *plugin) noteCapabilityGrant(ctx context.Context, cfg *config, snap *policySnapshot, observed observedContainer) {
	var declared [][]string
	if cfg.AllowlistEnabled() {
		declared = p.policy.declaredCapabilities(snap, p.observedLaunch(ctx, observed))
	}
	id := observed.ctr.GetId()
	if err := p.capGrants.note(id, declared); err != nil {
		p.logger.Error("cannot record the container's capability grant; the runtime wrapper refuses it every capability beyond the node's default set", "container", id, "error", err)
	}
}

// wrapperReadAnnotations are the annotations c8s-runc reads from the bundle
// (internal/cmds/c8srunc/ocifloor.go): the kubelet's static pod mark and the
// runtime's CRI identity of the container.
var wrapperReadAnnotations = []string{
	configSourceAnnotation,
	"io.kubernetes.cri.sandbox-namespace",
	"io.kubernetes.cri.sandbox-id",
	"io.kubernetes.cri.sandbox-uid",
	"io.kubernetes.cri.container-name",
	"io.kubernetes.cri.container-type",
}

// refuseSourceEdit refuses an NRI edit setting or removing an annotation
// c8s-runc reads from the bundle.
func refuseSourceEdit(adjust *api.ContainerAdjustment) error {
	for key := range adjust.GetAnnotations() {
		if name, _ := api.IsMarkedForRemoval(key); slices.Contains(wrapperReadAnnotations, name) {
			return fmt.Errorf("an NRI plugin edits the %s annotation", name)
		}
	}
	return nil
}

// unpinnedStaticPod refuses, on a worker, a static pod's container whose launch
// no base entry pins: c8s-runc's floor leaves a static pod to its template.
func (p *plugin) unpinnedStaticPod(ctx context.Context, cfg *config, observed observedContainer) error {
	if !cfg.Worker || !staticPod(observed.pod) {
		return nil
	}
	if p.policy.baseAdmitsPinned(p.observedLaunch(ctx, observed)) {
		return nil
	}
	return errors.New("a worker runs a static pod only on a launch a base entry pins")
}

func (p *plugin) meshLaunch(ctx context.Context, req *api.ValidateContainerAdjustmentRequest, observed observedContainer) (launch, declared allowlist.RunningContainer) {
	launch = p.observedLaunch(ctx, observed)
	declared = launch
	declared.Mounts = p.observedMounts(ctx, observed.pod, req.GetContainer())
	return launch, declared
}

func (p *plugin) admitGatedContainer(req *api.ValidateContainerAdjustmentRequest, snap *policySnapshot, observed observedContainer, launch, declared allowlist.RunningContainer, role string) error {
	adjusted := req.GetAdjust().GetLinux()
	if role == allowlist.RoleMesh && len(req.GetAdjust().GetCDIDevices()) > 0 {
		return errors.New("the mesh endpoint cannot defer CDI edits beyond validation")
	}
	return p.mesh.admit(observed.pod, observed.ctr, gatedContainer{
		role: role,
		// The worker reads the role from declared, the Pod CVM from launch.
		enforcesPeers: role == allowlist.RoleMesh && (p.enforcesPeerPolicy(snap, declared) || p.enforcesPeerPolicy(snap, launch)),
		mountsPinned:  p.policy.bindsRoleMountsSnapshot(snap, declared, role),
		digest:        launch.Digest,
		argv:          launch.Argv,
		namespaces:    adjusted.GetNamespaces(),
		netDevices:    adjusted.GetNetDevices(),
	})
}

func bindDestinations(mounts []allowlist.ObservedMount) []string {
	destinations := make([]string, len(mounts))
	for i, m := range mounts {
		destinations[i] = m.Destination
	}
	return destinations
}

// adjustedLaunchContainer applies the env/argv part of cumulative NRI edits.
// For valid unique input names this is equivalent to NRI's AdjustEnv: the last
// edit per name wins; marked names are removed. Order is irrelevant to policy.
// Invalid input or deferred CDI injection yields unknown env evidence, so only
// unrestricted env policies can admit it at this stage. Never guess an empty env.
func adjustedLaunchContainer(req *api.ValidateContainerAdjustmentRequest) (*api.Container, *allowlist.EnvObservation) {
	ctr := proto.Clone(req.GetContainer()).(*api.Container)
	adjust := req.GetAdjust()
	if len(adjust.GetArgs()) > 0 {
		ctr.Args = slices.Clone(adjust.GetArgs())
	}
	if len(adjust.GetCDIDevices()) > 0 {
		return ctr, nil
	}
	if len(adjust.GetEnv()) == 0 {
		return ctr, containerEnv(ctr)
	}
	if _, err := observeEnv(ctr); err != nil {
		return ctr, nil
	}
	values := map[string]string{}
	for _, entry := range ctr.Env {
		name, value, _ := strings.Cut(entry, "=")
		values[name] = value
	}
	for _, edit := range adjust.GetEnv() {
		if edit == nil {
			return ctr, nil
		}
		name, remove := edit.IsMarkedForRemoval()
		if name == "" || strings.ContainsAny(name, "=\x00") {
			return ctr, nil
		}
		if remove {
			delete(values, name)
		} else {
			values[name] = edit.Value
		}
	}
	ctr.Env = nil
	for name, value := range values {
		ctr.Env = append(ctr.Env, name+"="+value)
	}
	return ctr, containerEnv(ctr)
}

// adjustedMounts observes cumulative edits; deferred CDI leaves evidence unavailable.
func (p *plugin) adjustedMounts(ctx context.Context, req *api.ValidateContainerAdjustmentRequest, ctr *api.Container) []allowlist.ObservedMount {
	if len(req.GetAdjust().GetCDIDevices()) > 0 {
		return nil
	}
	for _, edit := range req.GetAdjust().GetMounts() {
		if edit == nil {
			return nil
		}
		destination, remove := edit.IsMarkedForRemoval()
		ctr.Mounts = slices.DeleteFunc(ctr.Mounts, func(m *api.Mount) bool {
			return m.GetDestination() == destination
		})
		if !remove {
			ctr.Mounts = append(ctr.Mounts, proto.Clone(edit).(*api.Mount))
		}
	}
	return p.observedMounts(ctx, req.GetPod(), ctr)
}
