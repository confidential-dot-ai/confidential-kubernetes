package nriimagepolicy

import (
	"context"
	"fmt"
	"slices"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// A node service is a pod of one container serving the whole node: a component
// set entry marked nodeService, which pins its digest, command, args,
// environment and mounts. Admission excuses its container the host-privilege
// rules exactly as the measured base excuses a static pod it pins
// (nodetcb.go), host ports aside, and records the grant for the runtime
// wrapper's floor (nodeservicegrants.go). The control plane writes the pod, so
// two rules hold it to what the entry leaves: the container runs alone in its
// pod, and one pod of that entry runs on the node. A pod CVM admits no node
// service. See docs/allowlist-and-capabilities.md.

// nodeServiceRule names the rule in a refusal's log and audit record.
const nodeServiceRule = "node_service"

// nodeServiceOf is the node-service entry a component set in force binds to
// this container's launch, and the refusal when the pod it runs in is not that
// node service's pod.
//
// The digest is resolved only where the applied document declares a node
// service, so an ordinary container costs no containerd round-trip.
func (p *plugin) nodeServiceOf(ctx context.Context, snap *policySnapshot, observed observedContainer) (allowlist.NodeServiceRef, error) {
	if !p.admitsNodeServices(snap) {
		return allowlist.NodeServiceRef{}, nil
	}
	service, _ := p.policy.nodeServiceOf(snap, p.observedLaunch(ctx, observed))
	if err := p.nodeServiceRefusal(snap, observed, service); err != nil {
		return allowlist.NodeServiceRef{}, err
	}
	return service, nil
}

// admitsNodeServices reports a node that is not a pod CVM whose applied
// document declares a node service.
func (p *plugin) admitsNodeServices(snap *policySnapshot) bool {
	return !p.cfg.podRole() && p.policy.declaresNodeService(snap)
}

// nodeServiceRefusal is why this container may not run in this sandbox, nil
// when it may. The rules read the containers the inventory records for each
// sandbox and the containers running now, so judging one container again — at
// its start, at a recheck or after this enforcer restarted — judges it the
// same, and a kubelet that starts the entry's container again takes the place
// of its stopped predecessor. Records the inventory cannot read refuse.
func (p *plugin) nodeServiceRefusal(snap *policySnapshot, observed observedContainer, service allowlist.NodeServiceRef) error {
	sandboxID := observed.pod.GetId()
	if service.Entry == "" {
		return p.besideNodeServiceRefusal(snap, sandboxID)
	}
	recorded, err := p.recordedBySandbox()
	if err != nil {
		return fmt.Errorf("node service %q cannot be judged: %w", service.Entry, err)
	}
	admitted := p.nodeServicesBySandbox(snap, recorded)
	if other, found := notAdmittedBy(admitted[sandboxID], service.Entry); found {
		return fmt.Errorf("a node service runs alone in its pod: node service %q runs beside the container admitted as %s", service.Entry, other.digest)
	}
	if holder := sandboxHolding(admitted, sandboxID, service.Entry); holder != "" {
		return fmt.Errorf("a node service runs in one pod on the node: node service %q runs in sandbox %s", service.Entry, holder)
	}
	// Two containers of one launch share a record, so the running containers
	// tell a second copy of the node service from the container being judged.
	if beside := p.runningContainerBeside(sandboxID, observed.ctr.GetId()); beside != "" {
		return fmt.Errorf("a node service runs alone in its pod: node service %q runs beside container %q", service.Entry, beside)
	}
	return nil
}

// runningContainerBeside names a container on the running set in the sandbox
// other than containerID, "" when there is none.
func (p *plugin) runningContainerBeside(sandboxID, containerID string) string {
	for _, c := range p.running.list() {
		if c.pod.GetId() == sandboxID && c.ctr.GetId() != containerID {
			return c.ctr.GetName()
		}
	}
	return ""
}

// besideNodeServiceRefusal is why a container no node-service entry admits may
// not run in this sandbox: the pod runs a node service, or its records cannot
// be read.
func (p *plugin) besideNodeServiceRefusal(snap *policySnapshot, sandboxID string) error {
	own, err := p.recordedContainers(sandboxID)
	if err != nil {
		return fmt.Errorf("a node service runs alone in its pod: the pod's records cannot be read: %w", err)
	}
	if held := nodeServiceIn(p.nodeServicesAdmitting(snap, own)); held != "" {
		return fmt.Errorf("a node service runs alone in its pod: the pod runs node service %q", held)
	}
	return nil
}

// admittedContainer is a recorded container and the node-service entry a set
// in force binds to the launch it was admitted under, "" for none.
type admittedContainer struct {
	digest string
	entry  string
}

// nodeServicesBySandbox is nodeServicesAdmitting for each sandbox's recorded
// containers.
func (p *plugin) nodeServicesBySandbox(snap *policySnapshot, recorded map[string][]workloadclaims.SandboxContainer) map[string][]admittedContainer {
	bySandbox := make(map[string][]admittedContainer, len(recorded))
	for sandboxID, containers := range recorded {
		bySandbox[sandboxID] = p.nodeServicesAdmitting(snap, containers)
	}
	return bySandbox
}

// nodeServicesAdmitting pairs each recorded container with the node-service
// entry it was admitted by.
func (p *plugin) nodeServicesAdmitting(snap *policySnapshot, containers []workloadclaims.SandboxContainer) []admittedContainer {
	admitted := make([]admittedContainer, 0, len(containers))
	for _, c := range containers {
		service, _ := p.policy.nodeServiceOf(snap, c.Running())
		admitted = append(admitted, admittedContainer{digest: c.Digest, entry: service.Entry})
	}
	return admitted
}

// notAdmittedBy is a container that entry did not admit, found false when
// entry admitted all of them.
func notAdmittedBy(containers []admittedContainer, entry string) (admittedContainer, bool) {
	for _, c := range containers {
		if c.entry != entry {
			return c, true
		}
	}
	return admittedContainer{}, false
}

// nodeServiceIn is the node-service entry one of these containers was admitted
// by, "" when none was.
func nodeServiceIn(containers []admittedContainer) string {
	for _, c := range containers {
		if c.entry != "" {
			return c.entry
		}
	}
	return ""
}

// sandboxHolding is the sandbox other than this one with a container admitted
// by entry, "" when none has one.
func sandboxHolding(admitted map[string][]admittedContainer, sandboxID, entry string) string {
	for id, containers := range admitted {
		if id == sandboxID {
			continue
		}
		if admitsAny(containers, entry) {
			return id
		}
	}
	return ""
}

// admitsAny reports whether entry admitted one of these containers.
func admitsAny(containers []admittedContainer, entry string) bool {
	return slices.ContainsFunc(containers, func(c admittedContainer) bool { return c.entry == entry })
}

// noteNodeService records a node service's grant for the runtime wrapper's
// privilege floor, and refuses a container of a pod the node-service rules do
// not admit, unless the policy mode is audit. The record belongs to the
// validation hook, as the capability grant does: the wrapper reads it at the
// create. A refused container is granted nothing.
func (p *plugin) noteNodeService(ctx context.Context, cfg *config, snap *policySnapshot, observed observedContainer) error {
	service, refusal := p.nodeServiceAtValidation(ctx, snap, observed)
	if err := p.enforcedNodeServiceRefusal(cfg, observed, refusal); err != nil {
		return err
	}
	var granted [][]string
	if service.Entry != "" {
		granted = [][]string{{service.Entry}}
		p.logger.Info("admitting a node service past the host-privilege rules",
			"namespace", observed.pod.GetNamespace(), "pod", observed.pod.GetName(),
			"container", observed.ctr.GetName(), "entry", service.Entry, "set", service.Set.Version)
	}
	if err := p.nodeServiceGrants.note(observed.ctr.GetId(), granted); err != nil {
		p.logger.Error("cannot record the container's node-service grant; the runtime wrapper holds it to the privilege floor",
			"container", observed.ctr.GetId(), "error", err)
	}
	return nil
}

// enforcedNodeServiceRefusal is a refusal of the node-service rules as the
// sandbox policy and the policy mode hold it at validation.
func (p *plugin) enforcedNodeServiceRefusal(cfg *config, observed observedContainer, refusal error) error {
	err := p.sandboxedNodeServiceRefusal(cfg, observed, refusal)
	if cfg.Policy.Mode == ModeAudit {
		return nil
	}
	return err
}

// sandboxedNodeServiceRefusal is a refusal of the node-service rules as the
// sandbox policy holds it: off ignores it, audit records and admits it, and
// enforce records and returns it.
func (p *plugin) sandboxedNodeServiceRefusal(cfg *config, observed observedContainer, refusal error) error {
	if refusal == nil || !cfg.sandboxObserved() {
		return nil
	}
	subject := containerSubject(nodeServiceRule, observed.pod, observed.ctr, observed.imageRef)
	if cfg.sandboxMode() == SandboxAudit {
		p.auditPrivilege(subject, refusal)
		return nil
	}
	p.denyPrivilege(subject, refusal)
	return refusal
}
