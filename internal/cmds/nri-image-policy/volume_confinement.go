package nriimagepolicy

// A volume whose content the control plane supplies is mounted noexec, nosuid
// and nodev, recursively and with private propagation, in a member pod: this
// plugin adds the options at create, and the runtime wrapper's floor refuses a
// bundle without them
// (docs/node-exec-mode.md, "The privilege floor").

import (
	"path"
	"slices"
	"strings"

	"github.com/containerd/nri/pkg/api"
	"google.golang.org/protobuf/proto"
)

// confinementOptions hold the volume, and every mount beneath it now or later,
// to noexec, nosuid and nodev.
var confinementOptions = []string{
	"nodev",
	"noexec",
	"nosuid",
	"rnodev",
	"rnoexec",
	"rnosuid",
	"rprivate",
}

// confinementReversals are the options that undo confinementOptions.
var confinementReversals = []string{
	"dev",
	"exec",
	"rdev",
	"rexec",
	"rshared",
	"rslave",
	"rsuid",
	"shared",
	"slave",
	"suid",
}

// ControlPlaneVolume reports a mount of something the kubelet staged for the
// pod and container a bundle's CRI annotations name, other than an emptyDir.
func ControlPlaneVolume(podUID, sandboxID, containerName string, m *api.Mount) bool {
	return controlPlaneVolume(bundleMountContext(podUID, sandboxID, containerName), m)
}

// controlPlaneVolume reports, by its source alone, a mount of anything in this
// pod's kubelet directory but one of its emptyDirs: its other volumes, subPath
// binds, hosts file and termination logs, and any host path into it.
func controlPlaneVolume(ctx MountContext, m *api.Mount) bool {
	if !ctx.valid() {
		return false
	}
	staged, inPodDir := strings.CutPrefix(path.Clean(m.GetSource()), kubeletRoot+"/pods/"+ctx.PodUID+"/")
	return inPodDir && !emptyDirPath(staged)
}

// emptyDirPath reports a path in a pod's kubelet directory at or below one of
// its emptyDirs.
func emptyDirPath(staged string) bool {
	name, ok := strings.CutPrefix(staged, "volumes/"+emptyDirPlugin+"/")
	return ok && name != ""
}

// ConfinedVolumeOptions reports mount options that carry every confinement
// option and undo none.
func ConfinedVolumeOptions(options []string) bool {
	for _, option := range confinementOptions {
		if !slices.Contains(options, option) {
			return false
		}
	}
	return !slices.ContainsFunc(options, reversesConfinement)
}

func reversesConfinement(option string) bool {
	return slices.Contains(confinementReversals, option)
}

// confinedVolumes are replacements for the container's control-plane volumes
// that are not confined yet: NRI replaces the mount at a replacement's
// destination. A pod in a namespace trusted policy exempts keeps its volumes
// as the kubelet asked.
func (p *plugin) confinedVolumes(pod *api.PodSandbox, ctr *api.Container) []*api.Mount {
	if p.mesh.policy.exempts(pod.GetNamespace()) {
		return nil
	}
	ctx := MountContext{PodUID: pod.GetUid(), SandboxID: pod.GetId(), Pod: pod, Container: ctr}
	var replacements []*api.Mount
	for _, m := range ctr.GetMounts() {
		if controlPlaneVolume(ctx, m) && !ConfinedVolumeOptions(m.GetOptions()) {
			replacements = append(replacements, withConfinementOptions(m))
		}
	}
	return replacements
}

// withConfinementOptions is a copy of m without the options that reverse the
// confinement, and with each confinement option once.
func withConfinementOptions(m *api.Mount) *api.Mount {
	replacement := proto.Clone(m).(*api.Mount)
	replacement.Options = slices.DeleteFunc(replacement.Options, reversesConfinement)
	for _, option := range confinementOptions {
		if !slices.Contains(replacement.Options, option) {
			replacement.Options = append(replacement.Options, option)
		}
	}
	return replacement
}

// withConfinedVolumes adds the confined replacements to the node's own binds.
// A node bind at a volume's destination already replaces the volume, and NRI
// refuses two edits of one destination, so that volume gets no replacement.
func withConfinedVolumes(own *api.ContainerAdjustment, replacements []*api.Mount) *api.ContainerAdjustment {
	replacements = slices.DeleteFunc(replacements, func(m *api.Mount) bool {
		return bindsAt(own, m.GetDestination())
	})
	if len(replacements) == 0 {
		return own
	}
	if own == nil {
		own = &api.ContainerAdjustment{}
	}
	own.Mounts = append(own.Mounts, replacements...)
	return own
}

func bindsAt(adjustment *api.ContainerAdjustment, destination string) bool {
	return slices.ContainsFunc(adjustment.GetMounts(), func(m *api.Mount) bool { return m.GetDestination() == destination })
}
