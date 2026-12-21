package nriimagepolicy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// admitWhileInitializing decides a container seen after NRI registration but
// before the first allowlist fetch: audit mode passes, everything else takes
// the ordinary check. The base allowlist admits ahead of the empty startup
// snapshot, so bootstrap images are admitted and nothing else is.
func (p *plugin) admitWhileInitializing(ctx context.Context, cfg *config, pod *api.PodSandbox, ctr *api.Container, imageRef string) error {
	log := p.logger.With(
		"namespace", pod.GetNamespace(),
		"pod", pod.GetName(),
		"container", ctr.GetName(),
	)

	if cfg.Policy.Mode == ModeAudit {
		log.Warn("plugin initializing: would deny container creation (audit mode)")
		return nil
	}
	verdict, reason := p.checkContainer(ctx, cfg, pod, ctr, imageRef)
	if verdict == verdictDeny {
		log.Warn("plugin initializing: denying container creation", "denial", reason)
		return fmt.Errorf("image policy plugin initializing: %s", reason)
	}
	return nil
}

// CreateContainer supplies the socket mount, confines the volumes the control
// plane supplies, and checks digest/argv early.
// Final admission is at StartContainer, where containerd reports the persisted
// OCI spec after all NRI/CDI edits.
// Nothing is added to the admission history until that final check.
func (p *plugin) CreateContainer(ctx context.Context, pod *api.PodSandbox, ctr *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	defer p.cvm().lockAdmission()()
	if err := p.cvm().refuseLapsedRuntime(); err != nil {
		return nil, nil, err
	}
	imageRef, err := p.cvm().imageOf(pod, ctr)
	if err != nil {
		return nil, nil, p.denyContainerCreation(pod.GetId(), ctr.GetName(), err)
	}
	verdict, reason := p.checkContainerPhase(ctx, p.cfg, pod, ctr, imageRef, launchPreliminary)
	if verdict == verdictDeny && p.cfg.Policy.Mode != ModeAudit {
		if !p.Ready() {
			refusal := fmt.Errorf("image policy plugin initializing: %s", reason)
			p.cvm().denyCreation(pod, ctr, refusal)
			return nil, nil, refusal
		}
		return nil, nil, p.denyContainerCreation(pod.GetId(), ctr.GetName(), fmt.Errorf("%s", reason))
	}
	adjustment, err := p.cvm().containerMounts(ctx, pod, ctr)
	if err != nil && p.cfg.Policy.Mode != ModeAudit {
		return nil, nil, p.denyContainerCreation(pod.GetId(), ctr.GetName(), err)
	}
	return withConfinedVolumes(adjustment, p.confinedVolumes(pod, ctr)), nil, nil
}

// StartContainer tracks the container as running ahead of its admission, so a
// KillRevoked that follows an allowlist newer than the one admitStart read
// still sees it. A refusal the runtime received leaves the running set. One
// it abandoned may still start on a runtime that predates the NRI failure
// policy, where no runtime wrapper refuses it on its unreleased start record,
// so it is stopped. The runtime drops this plugin with the call, so Run waits
// for that stop.
func (p *plugin) StartContainer(ctx context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	p.startCalls.Add(1)
	defer p.startCalls.Done()
	p.running.add(pod, ctr)
	err := p.admitStart(ctx, pod, ctr)
	if err == nil {
		return nil
	}
	if ctx.Err() == nil {
		p.running.remove(ctr.GetId())
		return err
	}
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abandonedStopTimeout)
	defer cancel()
	p.stopUncheckedStart(stopCtx, p.cfg, pod, ctr)
	return err
}

// abandonedStopTimeout bounds the stop of an abandoned start, and with it how
// long Run holds the exit of a dropped plugin.
const abandonedStopTimeout = 10 * time.Second

// admitStart runs before task.Start/execve. Its environment is the final
// persisted OCI spec, unlike CreateContainer (or adjustment validation), which
// precedes other plugins and runtime CDI injection. Start updates cannot edit
// argv/env. Failed checks leave no admitted-container evidence. A call the
// runtime abandoned after the checks passed leaves what they recorded, such as
// the inventory record and the mesh exits and note, but no start grant and no
// released start record. It is the
// first check with a container root, so it measures fs-verity digests.
func (p *plugin) admitStart(ctx context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	defer p.cvm().lockAdmission()()
	if err := p.cvm().refuseLapsedRuntime(); err != nil {
		return err
	}
	delete(p.podStarts, ctr.GetId())
	ctx = p.withVerityCheck(withResolved(ctx))
	cfg := p.cfg
	imageRef, err := p.cvm().imageOf(pod, ctr)
	if err != nil {
		return p.denyContainer(pod.GetId(), err)
	}
	credentialSource, err := p.cvm().gateStart(ctx, pod, ctr, imageRef)
	if err != nil {
		// As at validation, a pod recovery has not reached yet is refused
		// transiently, so the start after recovery meets no lifetime denial.
		if !cfg.podRole() && errors.Is(err, errSandboxOffRecord) && !p.mesh.recoveryDone() {
			return err
		}
		return p.denyContainer(pod.GetId(), err)
	}
	if err := p.admitContainer(ctx, cfg, pod, ctr, imageRef); err != nil {
		return err
	}
	if err := p.refuseBehindTheTA(ctx, pod, ctr, imageRef); err != nil {
		return err
	}
	if err := p.admitOnComponentSets(ctx, cfg, pod, ctr, imageRef); err != nil {
		return p.denyContainer(pod.GetId(), err)
	}
	if err := p.measureStarted(ctx, imageRef); err != nil {
		p.cvm().endIdentityForRefusal(pod, err)
		return err
	}
	unlock := p.mesh.lockStarts(pod)
	defer unlock()
	if err := p.bindExits(ctx, pod, ctr, imageRef); err != nil {
		return p.denyContainer(pod.GetId(), fmt.Errorf("mesh gate: container %s of pod %s/%s: %w", ctr.GetName(), pod.GetNamespace(), pod.GetName(), err))
	}
	// INVARIANT: recorded whether or not the first pull has settled; an
	// unresolved digest closes the sandbox's inventory answer for its life.
	p.noteMeshStarted(ctx, pod, ctr, imageRef)
	p.recordForInventory(ctx, pod, ctr, imageRef)
	p.noteVerityDigests(ctx, ctr)
	if err := p.cvm().finishStart(ctx, pod, ctr, credentialSource); err != nil {
		return err
	}
	// A call the runtime abandoned grants nothing. It keeps what the checks
	// recorded: the runtime may have started the container anyway.
	err = ctx.Err()
	if err == nil {
		err = p.releaseStart(ctr)
	}
	if err != nil {
		delete(p.podStarts, ctr.GetId())
	}
	return err
}

// admitContainer refuses a start the image policy denies.
func (p *plugin) admitContainer(
	ctx context.Context,
	cfg *config,
	pod *api.PodSandbox,
	ctr *api.Container,
	imageRef string,
) error {
	if !p.Ready() {
		if err := p.admitWhileInitializing(ctx, cfg, pod, ctr, imageRef); err != nil {
			p.cvm().endIdentityForRefusal(pod, err)
			return err
		}
		return nil
	}
	verdict, reason := p.checkContainer(ctx, cfg, pod, ctr, imageRef)
	if verdict == verdictDeny && cfg.Policy.Mode != ModeAudit {
		return p.denyContainer(pod.GetId(), fmt.Errorf("%s", reason))
	}
	return nil
}

// noteMeshStarted tells the gate a pod's mesh endpoint is running, the start
// the rest of the pod waits on.
func (p *plugin) noteMeshStarted(ctx context.Context, pod *api.PodSandbox, ctr *api.Container, imageRef string) {
	if !p.mesh.hosts(pod) {
		return
	}
	launch := p.observedLaunch(ctx, p.observeContainer(ctx, pod, ctr, imageRef))
	if p.roleOf(launch) == allowlist.RoleMesh {
		p.mesh.noteMeshStarted(pod.GetId())
	}
}
