package nriimagepolicy

import (
	"context"
	"errors"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// shouldCheckExisting reports whether the startup check has work — enforcement,
// inventory recovery, or both. See docs/getcert-workload-binding.md, Corner 4.
func (p *plugin) shouldCheckExisting() bool {
	return p.cfg.Policy.EnforceExisting || p.inventory != nil
}

// Synchronize is called when the plugin connects to containerd. It records every
// existing container, checks what it can, and kills violations when
// enforce_existing is set.
func (p *plugin) Synchronize(ctx context.Context, pods []*api.PodSandbox, ctrs []*api.Container) ([]*api.ContainerUpdate, error) {
	defer p.cvm().lockAdmission()()
	clear(p.podStarts)
	cfg := p.cfg
	if err := p.cvm().refuseLapsedRuntime(); err != nil {
		return nil, err
	}
	// The recovery and startup check below, or the deferred one, read these
	// containers' digest records; a removal meanwhile waits for them.
	p.digestHolds.hold(ctrs)
	deferred := false
	defer func() {
		if !deferred {
			p.digestHolds.release(p.verityDigests, ctrs)
		}
	}()
	if err := p.sweepStartRecords(ctrs); err != nil {
		p.logger.Warn("cannot remove the start records of containers the runtime no longer lists", "error", err)
	}
	if err := p.verityDigests.sweep(ctrs); err != nil {
		p.logger.Warn("cannot remove the fs-verity digest records of containers the runtime no longer lists", "error", err)
	}
	// Seed the inventory's sandbox set now, even when the container check is
	// deferred: sandbox existence needs no allowlist. These sandboxes are
	// adopted, not admitted: the runtime lists no exited or removed container,
	// so their history cannot be rebuilt and /digests answers closed for them
	// until the pod is recreated.
	if p.inventory != nil {
		for _, pod := range pods {
			p.inventory.adoptSandbox(pod.GetId())
		}
		for _, ctr := range ctrs {
			p.inventory.adoptSandbox(ctr.GetPodSandboxId())
		}
		p.inventory.awaitRecovery()
	}

	// Ahead of every other decision: on a node image a container that already
	// exists means admission was not in place when it started The
	// call does not return when that is what happened. A Pod guest keeps no
	// admission history across a plugin restart, so a restart within one boot
	// ends the Pod identity and stops the Pod's containers. Its runtime starts
	// only once the pod is assigned, so the first registration is the assigned
	// one and no restart is expected before the pod runs.
	if p.boot.check(ctx, p, pods, ctrs) {
		p.bootRestart.Store(true)
		p.endPodIdentity(errors.New("pod inventory was reconstructed after a plugin restart"))
		p.cvm().stopAfterRestart(ctx, pods, ctrs)
	}

	freshRegistration := !p.bootRestart.Load()
	if err := p.cvm().admitRegistration(pods, ctrs, freshRegistration); err != nil {
		return nil, err
	}
	p.trackRunning(pods, ctrs)
	p.stopUnchecked(ctx, cfg, pods, ctrs)
	p.cvm().noteRegistration(freshRegistration)

	// If not ready yet, defer recovery and the startup check until the Trust Authority init
	// completes: recovery needs the served allowlist to decide exits. Ready is
	// read under deferredMu so RunDeferredCheck cannot run between it and the
	// store and leave the batch unhandled.
	p.deferredMu.Lock()
	if !p.Ready() {
		p.digestHolds.release(p.verityDigests, p.deferredCtrs)
		p.deferredPods = pods
		p.deferredCtrs = ctrs
		deferred = true
		p.deferredMu.Unlock()
		p.logger.Info("plugin not ready, deferring recovery and the startup check",
			"pods", len(pods), "containers", len(ctrs))
		return nil, nil
	}
	p.deferredMu.Unlock()

	// One budget for the whole request: containerd's timeout bounds it, not
	// each container.
	ctx = p.withExistingVerityCheck(ctx)
	p.recoverExisting(ctx, pods, ctrs)
	// Recovery has run: a container create from here finds its pod on record or
	// is refused for its sandbox's life, no longer transiently.
	p.mesh.noteRecovered()

	if !p.shouldCheckExisting() {
		p.logger.Info("startup check disabled", "pods", len(pods), "containers", len(ctrs))
		return nil, nil
	}

	p.checkExisting(ctx, cfg, pods, ctrs)
	return nil, nil
}

// podsByID indexes the sandboxes the runtime reported by their sandbox ID, so
// a container can be matched to its pod by GetPodSandboxId.
func podsByID(pods []*api.PodSandbox) map[string]*api.PodSandbox {
	byID := make(map[string]*api.PodSandbox, len(pods))
	for _, pod := range pods {
		byID[pod.GetId()] = pod
	}
	return byID
}

// trackRunning adds every running container whose pod sandbox the runtime
// reported at registration to the running set: the containers the startup check
// can judge.
func (p *plugin) trackRunning(pods []*api.PodSandbox, ctrs []*api.Container) {
	podByID := podsByID(pods)
	for _, ctr := range ctrs {
		pod := podByID[ctr.GetPodSandboxId()]
		if pod == nil || ctr.GetState() != api.ContainerState_CONTAINER_RUNNING {
			continue
		}
		p.running.add(pod, ctr)
	}
}

// stopUnchecked stops each running container whose start record no start
// check released: the runtime started it without one where no runtime wrapper
// refuses that start, while this plugin was disconnected or, on a runtime that
// predates the NRI failure policy, timed out; or it started around the
// wrapper. The record is evidence of its own, so the stop waits for no
// allowlist.
func (p *plugin) stopUnchecked(ctx context.Context, cfg *config, pods []*api.PodSandbox, ctrs []*api.Container) {
	podByID := podsByID(pods)
	for _, ctr := range ctrs {
		pod := podByID[ctr.GetPodSandboxId()]
		if pod == nil || ctr.GetState() != api.ContainerState_CONTAINER_RUNNING {
			continue
		}
		unchecked, err := p.startUnchecked(ctr)
		if !unchecked {
			continue
		}
		if err != nil {
			p.logger.Error("cannot read a running container's start record; treating its start as unchecked",
				"namespace", pod.GetNamespace(), "pod", pod.GetName(), "container", ctr.GetName(), "error", err)
		}
		p.stopUncheckedStart(ctx, cfg, pod, ctr)
	}
}

// stopUncheckedStart stops a container that may run without a completed start
// check, under checkExisting's gates, and leaves it marked for
// retryUncheckedStops and every recheck if the stop fails.
func (p *plugin) stopUncheckedStart(ctx context.Context, cfg *config, pod *api.PodSandbox, ctr *api.Container) {
	if cfg.isExemptNamespace(pod.GetNamespace()) || !cfg.allowlistRevokesRunning() {
		p.logger.Warn("leaving a running container that started without a completed start check",
			"namespace", pod.GetNamespace(), "pod", pod.GetName(), "container", ctr.GetName(),
			"exempt_namespace", cfg.isExemptNamespace(pod.GetNamespace()), "enforcing", cfg.allowlistRevokesRunning())
		return
	}
	if !p.stopRunning(ctx, pod, ctr, uncheckedStart) {
		p.running.markUnchecked(ctr.GetId())
	}
}

const uncheckedStart = "started without a completed start check"

// uncheckedStopRetryInterval paces retryUncheckedStops. No allowlist change
// is awaited: the start record condemns the container under any policy.
const uncheckedStopRetryInterval = 10 * time.Second

// retryUncheckedStops stops again, every interval until ctx ends, each
// running container whose unchecked start survived its stop. It leaves the
// running set once a stop is delivered or the runtime reports it stopped.
func (p *plugin) retryUncheckedStops(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.stopUncheckedAgain(ctx)
		}
	}
}

// stopUncheckedAgain makes one stop attempt per marked container, each under
// its own timeout so a hung kill does not hold up the rest.
func (p *plugin) stopUncheckedAgain(ctx context.Context) {
	for _, c := range p.running.list() {
		if ctx.Err() != nil {
			return
		}
		if !c.unchecked {
			continue
		}
		stopCtx, cancel := context.WithTimeout(ctx, abandonedStopTimeout)
		p.stopUncheckedStart(stopCtx, p.cfg, c.pod, c.ctr)
		cancel()
	}
}

// recoverExisting takes every sandbox running when this enforcer connected
// back under the mesh gate, or refuses it for its life.
func (p *plugin) recoverExisting(ctx context.Context, pods []*api.PodSandbox, ctrs []*api.Container) {
	podByID := podsByID(pods)
	bySandbox := map[string][]recoveredContainer{}
	workloads := map[string][]workloadclaims.SandboxContainer{}
	for _, ctr := range ctrs {
		pod := podByID[ctr.GetPodSandboxId()]
		if pod == nil || !p.mesh.hosts(pod) {
			continue
		}
		launch := p.observedLaunch(ctx, p.observeContainer(ctx, pod, ctr, ctr.GetAnnotations()[annotationImageName]))
		role := p.roleOf(launch)
		// Liveness is the running set, not the registration snapshot: a container
		// that started in the deferral window is not CONTAINER_RUNNING in the
		// snapshot but is on the running set, and its mesh endpoint opened the
		// gate, so recovery must see it as started.
		running := p.running.contains(ctr.GetId())
		bySandbox[pod.GetId()] = append(bySandbox[pod.GetId()], recoveredContainer{
			ctr: ctr,
			launch: gatedContainer{
				role:          role,
				enforcesPeers: role == allowlist.RoleMesh && p.enforcesPeerPolicy(p.policy.current(), launch),
				mountsPinned:  p.bindsRoleMounts(launch, role),
				digest:        launch.Digest,
				argv:          launch.Argv,
			},
			running: running,
		})
		// A container that never ran was never counted by admission. One that ran
		// counts whether it is still running or has since stopped, so the snapshot
		// state and the running set together decide it.
		if ctr.GetState() != api.ContainerState_CONTAINER_CREATED || running {
			workloads[pod.GetId()] = append(workloads[pod.GetId()], p.sandboxContainer(launch))
		}
	}
	for _, pod := range pods {
		if !p.mesh.hosts(pod) {
			continue
		}
		exits := p.recoveredExits(workloads[pod.GetId()])
		switch err := p.mesh.recoverPod(pod, bySandbox[pod.GetId()], exits); {
		case err == nil, errors.Is(err, errSandboxAlreadyOnRecord):
			// Already on record means protect() took the pod first; it is
			// protected, so this is not a failure to recover.
		default:
			p.removePodWithoutIdentity(pod, err)
		}
	}
	p.mesh.sweepExitGuards(pods)
}

// reportUnprotected names a pod whose sandbox the gate refused: a pod whose
// recovery this process refused gets no identity until it is deleted, any
// other failure refuses this sandbox's containers.
func (p *plugin) reportUnprotected(pod *api.PodSandbox, refusal error) {
	if errors.Is(refusal, errRecoveryRefusedPod) {
		p.removePodWithoutIdentity(pod, refusal)
		return
	}
	p.logger.Error("cannot protect a pod; every container of it will be refused",
		"namespace", pod.GetNamespace(),
		"pod", pod.GetName(),
		"error", refusal)
}

// The delete runs off this NRI callback, which containerd allows two seconds.
func (p *plugin) removePodWithoutIdentity(pod *api.PodSandbox, refusal error) {
	if !p.holdsNodeIdentity() {
		p.logPodWithoutIdentity(pod, refusal)
		return
	}
	p.logger.Warn("a pod running before this enforcer connected gets no identity; deleting it so a replacement can get one",
		"namespace", pod.GetNamespace(),
		"pod", pod.GetName(),
		"pod_uid", pod.GetUid(),
		"error", refusal)
	go func() {
		if err := p.deletePod(context.Background(), pod); !refusedPodGone(err) {
			p.logUndeletedPod(pod, err)
		}
	}()
}

// Only a node enforcer is given this node's delete (newPlugin).
func (p *plugin) holdsNodeIdentity() bool {
	return p.deletePod != nil
}

// logPodWithoutIdentity names the pod an operator deletes to let it get an
// identity.
func (p *plugin) logPodWithoutIdentity(pod *api.PodSandbox, refusal error) {
	p.logger.Warn("a pod running before this enforcer connected gets no identity; delete the pod to give it one",
		"namespace", pod.GetNamespace(),
		"pod", pod.GetName(),
		"pod_uid", pod.GetUid(),
		"error", refusal)
}

func (p *plugin) logUndeletedPod(pod *api.PodSandbox, failure error) {
	p.logger.Error("cannot delete a pod this enforcer refused; delete it to let a replacement get an identity",
		"namespace", pod.GetNamespace(),
		"pod", pod.GetName(),
		"pod_uid", pod.GetUid(),
		"error", failure)
}

// recoveredExits reads back the exit grant a running sandbox holds. An
// undecided or refused match grants none and carries the cause.
func (p *plugin) recoveredExits(containers []workloadclaims.SandboxContainer) recoveredExits {
	decision := p.recoveredExitDecision(containers)
	if decision.undecided != nil {
		return recoveredExits{cause: decision.undecided}
	}
	if decision.refusal != nil {
		return recoveredExits{cause: decision.refusal}
	}
	return recoveredExits{entry: decision.entry, exits: decision.exits}
}

// checkExisting records every container it is handed, checks the ones whose pod
// sandbox it was also handed, and kills violations when enforce_existing is set.
// It then ends every pod off its component sets.
func (p *plugin) checkExisting(ctx context.Context, cfg *config, pods []*api.PodSandbox, ctrs []*api.Container) {
	p.logger.Info("checking existing containers",
		"pods", len(pods), "containers", len(ctrs), "enforcing", cfg.Policy.EnforceExisting)

	podByID := podsByID(pods)

	if p.inventory != nil {
		defer p.inventory.recovered()
	}
	var killed, failed int
	for _, ctr := range ctrs {
		imageRef := ctr.GetAnnotations()[annotationImageName]
		pod := podByID[ctr.GetPodSandboxId()]
		p.cvm().recordExisting(ctx, pod, ctr, imageRef)
		if pod == nil {
			continue
		}
		verdict, denial := p.cvm().admitExisting(ctx, pod, ctr, imageRef)
		if verdict != verdictDeny {
			continue
		}
		// Never killed: stopping a platform container (kube-proxy, CoreDNS) can
		// cut the node. An unnamed repository is denied at the next create.
		if cfg.isExemptNamespace(pod.GetNamespace()) {
			p.logger.Warn("exempt namespace: leaving a running container whose image repository the namespace's exempt set does not name",
				"namespace", pod.GetNamespace(), "container", ctr.GetName())
			continue
		}
		// enforce_existing off: the check only feeds the inventory. A node
		// following a replica set's chain that has applied no Trust Authority allowlist
		// yet holds only its base allowlist, which lacks what the Trust Authority admitted
		// after an upgrade to a build its launch pins do not name: the first
		// applied allowlist rechecks the running containers (KillRevoked).
		if !cfg.allowlistRevokesRunning() || (cfg.Allowlist.Pull.CDSChain != "" && p.AppliedAllowlistVersion() == 0) {
			continue
		}
		// A restart of the gated plugin found a running container the current
		// allowlist does not admit. It has already run, so stopping it proves
		// nothing about what it did. Does not return.
		if p.escalateOnRestart() {
			p.boot.fatalExisting(pod, ctr)
		}
		// Off the running set since the snapshot: stopUnchecked stopped it, or
		// it exited.
		if ctr.GetState() == api.ContainerState_CONTAINER_RUNNING && !p.running.contains(ctr.GetId()) {
			continue
		}
		if p.stopRunning(ctx, pod, ctr, denial) {
			killed++
		} else {
			failed++
		}
	}
	p.endPodsOnEndedSets(ctx)

	p.logger.Info("existing-container check complete",
		"killed", killed, "failed", failed, "checked", len(ctrs), "enforcing", cfg.Policy.EnforceExisting)
}

// KillRevoked rechecks every running container against the allowlist just
// applied, and kills the ones it no longer admits under the same rules as the
// startup check, short of the boot gate's escalation.
func (p *plugin) KillRevoked(ctx context.Context) {
	cfg := p.cfg
	if !cfg.allowlistRevokesRunning() {
		return
	}
	running := p.running.list()
	var killed, failed int
	// One budget for the whole recheck, as in Synchronize.
	ctx = p.withExistingVerityCheck(ctx)
	for _, c := range running {
		if cfg.isExemptNamespace(c.pod.GetNamespace()) {
			continue
		}
		// The same image admission matched: on a Pod guest the staged pin,
		// not an alias the CRI annotation may have moved since.
		imageRef, err := p.cvm().imageOf(c.pod, c.ctr)
		verdict := verdictDeny
		denial := ""
		if c.unchecked {
			denial = uncheckedStart
		} else if err == nil {
			verdict, denial = p.checkContainer(ctx, cfg, c.pod, c.ctr, imageRef)
		} else {
			denial = err.Error()
		}
		if verdict != verdictDeny {
			continue
		}
		p.cvm().endIdentityForRefusal(c.pod, errors.New(denial))
		if p.killRunning(ctx, c.pod, c.ctr, denial) {
			killed++
		} else {
			failed++
		}
	}
	p.logger.Info("rechecked running containers against the applied allowlist",
		"version", p.AppliedAllowlistVersion(), "killed", killed, "failed", failed, "checked", len(running))
}

// recheckRunning applies the policy just put in force to what already runs:
// the whole of every pod whose component sets have ended or whose exits it no
// longer grants, then every single container the policy no longer admits.
func (p *plugin) recheckRunning(ctx context.Context) {
	p.endPodsOnEndedSets(ctx)
	p.endPodsPastTheirExits(ctx)
	p.KillRevoked(ctx)
}

// endPodsPastTheirExits ends each running pod holding exits the policy in
// force no longer grants it. A grant is never narrowed in place: its rules
// and the connections already open through them stay until the pod ends, and
// its controller replaces it under the exits in force.
func (p *plugin) endPodsPastTheirExits(ctx context.Context) {
	if !p.cfg.allowlistRevokesRunning() {
		return
	}
	for _, running := range p.runningPods() {
		pod := running[0].pod
		if p.cfg.isExemptNamespace(pod.GetNamespace()) {
			continue
		}
		cause := p.exitsRevoked(pod)
		if cause == nil {
			continue
		}
		ended := endedPod{pod: pod, cause: cause}
		for _, c := range running {
			ended.ctrs = append(ended.ctrs, c.ctr)
		}
		p.endPod(ctx, ended)
	}
}

// exitsRevoked judges a pod's held exits under its start lock, so a start
// that decided on the previous policy has recorded its grant first.
func (p *plugin) exitsRevoked(pod *api.PodSandbox) error {
	unlock := p.mesh.lockStarts(pod)
	defer unlock()
	entry, held := p.mesh.heldExits(pod.GetId())
	if entry == "" {
		return nil
	}
	return p.heldExitsRevoked(pod.GetId(), entry, held)
}

// endPodsOnEndedSets stops every container of each pod whose component sets
// have all ended and has the Pod deleted, so its controller replaces it on a
// set in force. KillRevoked stops a single container the policy no longer
// admits; a pod off its sets goes whole, because a main container left without
// its sidecars is cut off from the mesh and still holds its secrets.
func (p *plugin) endPodsOnEndedSets(ctx context.Context) {
	if !p.cfg.allowlistRevokesRunning() {
		return
	}
	for _, ended := range p.podsOffTheirSets() {
		p.endPod(ctx, ended)
	}
}

// endedPod is a pod the policy in force no longer admits whole, with the
// containers of it that still run and why they may not.
type endedPod struct {
	pod   *api.PodSandbox
	ctrs  []*api.Container
	cause error
}

// podsOffTheirSets are the pods running here whose recorded containers the
// component sets in force no longer admit.
func (p *plugin) podsOffTheirSets() []endedPod {
	var ended []endedPod
	for sandboxID, running := range p.runningPods() {
		recorded, err := p.recordedContainers(sandboxID)
		if err != nil {
			// A sandbox the inventory cannot answer for holds no identity;
			// KillRevoked judges its containers one by one.
			p.logger.Warn("cannot read a running pod's containers to judge its component sets",
				"sandbox", sandboxID, "error", err)
			continue
		}
		cause := p.componentSetRefusal(sandboxID, recorded)
		if cause == nil {
			continue
		}
		pod := endedPod{pod: running[0].pod, cause: cause}
		for _, c := range running {
			pod.ctrs = append(pod.ctrs, c.ctr)
		}
		ended = append(ended, pod)
	}
	return ended
}

// runningPods groups what runs on this node by the sandbox it runs in.
func (p *plugin) runningPods() map[string][]runningContainer {
	byPod := map[string][]runningContainer{}
	for _, c := range p.running.list() {
		byPod[c.pod.GetId()] = append(byPod[c.pod.GetId()], c)
	}
	return byPod
}

// endPod stops the pod's containers and has the Pod deleted.
func (p *plugin) endPod(ctx context.Context, ended endedPod) {
	p.logger.Warn("ending a pod the policy in force no longer admits whole",
		"namespace", ended.pod.GetNamespace(),
		"pod", ended.pod.GetName(),
		"containers", len(ended.ctrs),
		"error", ended.cause)
	p.cvm().endIdentityForRefusal(ended.pod, ended.cause)
	for _, ctr := range ended.ctrs {
		p.stopRunning(ctx, ended.pod, ctr, ended.cause.Error())
	}
	p.deleteEndedPod(ended.pod, ended.cause)
}

// stopRunning kills a running container and reports whether the kill was
// delivered. A delivered kill takes it off the running set, so no later check
// kills it again; one whose kill failed stays on it, for the next recheck.
func (p *plugin) stopRunning(ctx context.Context, pod *api.PodSandbox, ctr *api.Container, denial string) bool {
	if !p.killRunning(ctx, pod, ctr, denial) {
		return false
	}
	p.running.remove(ctr.GetId())
	return true
}

// The delete runs off the pull loop, which keeps polling while the API server
// answers.
func (p *plugin) deleteEndedPod(pod *api.PodSandbox, cause error) {
	if !p.holdsNodeIdentity() {
		p.logger.Warn("an ended pod keeps its Pod object; delete the pod to let a replacement run under the policy in force",
			"namespace", pod.GetNamespace(),
			"pod", pod.GetName(),
			"pod_uid", pod.GetUid(),
			"error", cause)
		return
	}
	go func() {
		if err := p.deletePod(context.Background(), pod); !refusedPodGone(err) {
			p.logger.Error("cannot delete an ended pod; delete the pod to let a replacement run under the policy in force",
				"namespace", pod.GetNamespace(),
				"pod", pod.GetName(),
				"pod_uid", pod.GetUid(),
				"error", err)
		}
	}()
}

// killRunning kills the task of a running container the checks denied for
// denial, and reports whether the kill was delivered.
func (p *plugin) killRunning(ctx context.Context, pod *api.PodSandbox, ctr *api.Container, denial string) bool {
	log := p.logger.With("namespace", pod.GetNamespace(), "pod", pod.GetName(), "container", ctr.GetName(), "denial", denial)
	if err := p.containerd.StopContainer(ctx, ctr.GetId()); err != nil {
		log.Error("failed to kill a denied running container", "error", err)
		return false
	}
	log.Warn("killed a denied running container")
	return true
}

// stopAfterRestart stops every running container a plugin restart found on a
// Pod guest. The identity has ended, so no start of the Pod is admitted again;
// stopping what already runs lets the kubelet report the Pod's containers
// terminated instead of leaving a Pod that runs but can never renew its
// credentials. Failures are logged: a container that stays up is still refused
// every later start and issuance.
func (c podCVM) stopAfterRestart(ctx context.Context, pods []*api.PodSandbox, ctrs []*api.Container) {
	p := c.p
	podByID := podsByID(pods)
	for _, ctr := range ctrs {
		if ctr.GetState() != api.ContainerState_CONTAINER_RUNNING {
			continue
		}
		pod := podByID[ctr.GetPodSandboxId()]
		if pod == nil {
			pod = &api.PodSandbox{Id: ctr.GetPodSandboxId()}
		}
		p.killRunning(ctx, pod, ctr, "pod identity ended by a plugin restart within this boot")
	}
}

// RunDeferredCheck recovers and checks the pods/containers that were seen
// during Synchronize before the plugin was ready. Should be called after
// SetReady and Trust Authority init.
func (p *plugin) RunDeferredCheck(ctx context.Context) {
	defer p.cvm().lockAdmission()()
	cfg := p.cfg

	p.deferredMu.Lock()
	pods := p.deferredPods
	ctrs := p.deferredCtrs
	p.deferredPods = nil
	p.deferredCtrs = nil
	p.deferredMu.Unlock()
	// Synchronize held these containers' digest records for this check.
	defer p.digestHolds.release(p.verityDigests, ctrs)

	// Recovery runs even with the check off: a pod off the gate's record is
	// refused for its life.
	ctx = p.withExistingVerityCheck(ctx)
	p.recoverExisting(ctx, pods, ctrs)
	// Recovery has run: a container create from here finds its pod on record or
	// is refused for its sandbox's life, no longer transiently.
	p.mesh.noteRecovered()

	if !p.shouldCheckExisting() {
		if p.inventory != nil {
			p.inventory.recovered()
		}
		return
	}

	if len(ctrs) == 0 {
		p.logger.Info("no deferred containers to check")
		if p.inventory != nil {
			p.inventory.recovered()
		}
		return
	}

	p.logger.Info("running deferred startup check", "pods", len(pods), "containers", len(ctrs))
	p.checkExisting(ctx, cfg, pods, ctrs)
}
