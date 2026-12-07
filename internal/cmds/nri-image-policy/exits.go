package nriimagepolicy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/secrets"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// exitDecision is what a pod's workload containers, one more starting among
// them, mean for its exits.
type exitDecision struct {
	// entry is the entry whose exits the pod holds with this container
	// running, and exits those exits; "" for none.
	entry string
	exits []exit
	// refusal keeps the starting container from running.
	refusal error
	// undecided is why the pod's containers could not be read.
	undecided error
	// version is the served allowlist the decision was read from.
	version uint64
	// shadowed are entries with exits never granted to this pod: their launch
	// is not pinned, or the pod completes them and another entry also admits
	// their containers.
	shadowed []string
}

// bindExits runs before a container of a member pod starts, under the pod's
// start lock (meshGate.lockStarts) until that container is on the inventory's
// record. A platform client role changes no match, so it is not weighed; it
// starts only while the sandbox's held exits are still granted, as the recheck
// judges them.
func (p *plugin) bindExits(ctx context.Context, pod *api.PodSandbox, ctr *api.Container, imageRef string) error {
	if !p.mesh.hosts(pod) {
		return nil
	}
	launch := p.observedLaunch(ctx, p.observeContainer(ctx, pod, ctr, imageRef))
	starting := p.sandboxContainer(launch)
	if len(secrets.WorkloadContainers([]workloadclaims.SandboxContainer{starting})) == 0 {
		if entry, held := p.mesh.heldExits(pod.GetId()); entry != "" {
			return p.heldExitsRevoked(pod.GetId(), entry, held)
		}
		return nil
	}
	return p.mesh.bindEntry(pod, p.exitDecision(pod.GetId(), starting))
}

// sandboxContainer is the view of an observed launch that secret release and
// the exit decision match a served allowlist against.
func (p *plugin) sandboxContainer(launch allowlist.RunningContainer) workloadclaims.SandboxContainer {
	return workloadclaims.SandboxContainer{
		Digest: launch.Digest,
		Argv:   launch.Argv,
		Env:    launch.Env,
		Mounts: launch.Mounts,
		Role:   p.roleOf(launch),
	}
}

// exitDecision reads the sandbox's workload containers from the inventory,
// as secret release does, adds the starting one, and decides on the node's
// current served allowlist.
func (p *plugin) exitDecision(sandboxID string, starting workloadclaims.SandboxContainer) exitDecision {
	snap := p.policy.current()
	if snap == nil || snap.pulled == nil {
		return exitDecision{undecided: errors.New("no served allowlist or inventory on this node yet")}
	}
	return p.decideRecorded(snap, sandboxID, starting)
}

// decideRecorded decides on snap from the sandbox's workload containers the
// inventory records, and those starting.
func (p *plugin) decideRecorded(snap *policySnapshot, sandboxID string, starting ...workloadclaims.SandboxContainer) exitDecision {
	if p.inventory == nil {
		return exitDecision{undecided: errors.New("no served allowlist or inventory on this node yet")}
	}
	_, reported, known, err := p.inventory.DigestsForSandbox(sandboxID)
	if err != nil {
		return exitDecision{undecided: err, version: snap.version}
	}
	if !known {
		return exitDecision{undecided: fmt.Errorf("the inventory does not know sandbox %s", sandboxID), version: snap.version}
	}
	decision := decideExits(snap.pulled, secrets.WorkloadContainers(append(reported, starting...)))
	decision.version = snap.version
	return decision
}

// heldExitsRevoked says why the allowlist in force no longer grants a pod the
// exits it holds from entry, or nil while it does. The document alone answers
// for a removed or narrowed entry; the recorded containers answer whether the
// pod still matches that entry alone, and a record that cannot be read leaves
// a grant the document still covers in place.
func (p *plugin) heldExitsRevoked(sandboxID, entry string, held []exit) error {
	snap := p.policy.current()
	if snap == nil || snap.pulled == nil {
		return nil
	}
	declared, ok := snap.pulled.Workloads[entry]
	if !ok {
		return fmt.Errorf("allowlist version %d removed entry %q, whose exits the pod holds", snap.version, entry)
	}
	if outside := exitsOutside(held, exitsOf(declared.Egress)); len(outside) > 0 {
		return fmt.Errorf("allowlist version %d narrowed entry %q, which no longer declares exit(s) %v the pod holds", snap.version, entry, outside)
	}
	decision := p.decideRecorded(snap, sandboxID)
	switch {
	case decision.undecided != nil:
		p.logger.Warn("kept a pod's exits its entry still declares: whether it still matches that entry alone cannot be read",
			"sandbox", sandboxID, "entry", entry, "allowlist_version", snap.version, "error", decision.undecided)
		return nil
	case decision.refusal != nil:
		return fmt.Errorf("allowlist version %d: %w", snap.version, decision.refusal)
	case decision.entry != entry:
		return fmt.Errorf("under allowlist version %d the pod no longer matches entry %q alone, whose exits it holds", snap.version, entry)
	}
	return nil
}

// exitsOutside are the held exits no declared exit covers.
func exitsOutside(held, declared []exit) []exit {
	var outside []exit
	for _, h := range held {
		if !slices.ContainsFunc(declared, func(e exit) bool {
			return e.Port == h.Port && e.Range.Bits() <= h.Range.Bits() && e.Range.Contains(h.Range.Addr())
		}) {
			outside = append(outside, h)
		}
	}
	return outside
}

// recoveredExitDecision decides a running sandbox's exits from the containers
// the runtime lists for it, on the node's current served allowlist.
func (p *plugin) recoveredExitDecision(containers []workloadclaims.SandboxContainer) exitDecision {
	snap := p.policy.current()
	if snap == nil || snap.pulled == nil {
		return exitDecision{undecided: errors.New("no served allowlist on this node yet")}
	}
	decision := decideExits(snap.pulled, secrets.WorkloadContainers(containers))
	decision.version = snap.version
	return decision
}

// decideExits decides a pod's exits from its workload containers alone,
// whatever order they started in.
//
// An entry with exits claims a pod once the containers it admits include all
// its main containers and no other entry admits all of them: from then on,
// whatever else starts, the pod can only be that entry. A claimed pod runs
// that entry and nothing else, so a container foreign to it is refused, and
// the pod holds the entry's exits as soon as it is claimed. Containers only
// ever join a pod's record, so a claim, once made, stands, and every start
// order of one set of containers ends in the same outcome: exits granted, a
// container refused, or no exits and no refusal. A claimed set with no
// foreign container is the entry's unique match, so a pod holds exits only
// when it matches their entry by the rule secret release uses.
func decideExits(served *allowlist.Allowlist, running []allowlist.RunningContainer) exitDecision {
	var claims, shadowed []string
	for _, name := range slices.Sorted(maps.Keys(served.Workloads)) {
		entry := served.Workloads[name]
		if len(entry.Egress) == 0 {
			continue
		}
		own := admittedBy(entry, running)
		if len(own) == 0 || len(entry.Diff(own).MissingMains) > 0 {
			continue
		}
		if err := entry.PinnedForEgress(); err != nil {
			// A served document the strict rule did not check: the entry
			// claims nothing and grants nothing.
			shadowed = append(shadowed, fmt.Sprintf("%s (%v)", name, err))
			continue
		}
		if shadow := otherAdmitting(served, name, own); shadow != "" {
			shadowed = append(shadowed, fmt.Sprintf("%s (also admitted by %s)", name, shadow))
			continue
		}
		claims = append(claims, name)
	}
	switch len(claims) {
	case 0:
		return exitDecision{shadowed: shadowed}
	case 1:
	default:
		return exitDecision{refusal: fmt.Errorf("the pod's containers complete allowlist entries %v, which each declare exits; a pod holding exits runs one entry alone", claims)}
	}
	name := claims[0]
	entry := served.Workloads[name]
	if foreign := len(running) - len(admittedBy(entry, running)); foreign > 0 {
		return exitDecision{refusal: fmt.Errorf("the pod runs allowlist entry %q, which declares exits, and %d container(s) that entry does not declare; a pod holding exits runs its entry alone", name, foreign)}
	}
	return exitDecision{entry: name, exits: exitsOf(entry.Egress)}
}

// exitsOf are the exits an entry's egress declares.
func exitsOf(egress []allowlist.Egress) []exit {
	exits := make([]exit, 0, len(egress))
	for _, e := range egress {
		exits = append(exits, exit{Range: e.CIDR, Port: e.Port})
	}
	return exits
}

// admittedBy are the running containers one of entry's declared containers
// admits.
func admittedBy(entry allowlist.Workload, running []allowlist.RunningContainer) []allowlist.RunningContainer {
	var own []allowlist.RunningContainer
	for _, r := range running {
		if len(entry.Diff([]allowlist.RunningContainer{r}).Foreign) == 0 {
			own = append(own, r)
		}
	}
	return own
}

// otherAdmitting names an entry other than name that admits every one of
// containers, "" when none does.
func otherAdmitting(served *allowlist.Allowlist, name string, containers []allowlist.RunningContainer) string {
	for _, other := range slices.Sorted(maps.Keys(served.Workloads)) {
		if other != name && len(served.Workloads[other].Diff(containers).Foreign) == 0 {
			return other
		}
	}
	return ""
}
