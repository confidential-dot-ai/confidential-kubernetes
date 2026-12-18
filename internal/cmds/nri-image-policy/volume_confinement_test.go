package nriimagepolicy

import (
	"slices"
	"testing"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// The create's adjustment replaces each volume the control plane fills with a
// copy that adds noexec, nosuid and nodev and drops what would undo them; the
// pod's own emptyDirs, the node's binds and other pods' paths are left alone.
func TestCreateConfinesControlPlaneVolumes(t *testing.T) {
	t.Parallel()
	const volumes = "/var/lib/kubelet/pods/pod-uid/volumes/"
	confined := []string{"rbind", "rprivate", "ro", "nodev", "noexec", "nosuid", "rnodev", "rnoexec", "rnosuid"}
	for _, tc := range []struct {
		name      string
		namespace string
		mount     *api.Mount
		want      []string
	}{
		{name: "a ConfigMap", mount: volumeMount("/cfg", volumes+"kubernetes.io~configmap/cfg"), want: confined},
		{name: "the service-account token", mount: volumeMount("/var/run/secrets/kubernetes.io/serviceaccount", volumes+"kubernetes.io~projected/kube-api-access-x2k9"), want: confined},
		{name: "a subPath", mount: volumeMount("/cfg/app.conf", "/var/lib/kubelet/pods/pod-uid/volume-subpaths/cfg/app/0"), want: confined},
		{name: "an unclean destination", mount: volumeMount("/cfg/", volumes+"kubernetes.io~configmap/cfg"), want: confined},
		{name: "a host-to-container volume", mount: &api.Mount{Destination: "/cfg", Type: "bind", Source: volumes + "kubernetes.io~secret/cfg", Options: []string{"rbind", "rslave", "ro"}}, want: []string{"rbind", "ro", "nodev", "noexec", "nosuid", "rnodev", "rnoexec", "rnosuid", "rprivate"}},
		{name: "options that undo the confinement", mount: &api.Mount{Destination: "/cfg", Type: "bind", Source: volumes + "kubernetes.io~secret/cfg", Options: []string{"rbind", "exec", "rsuid", "dev"}}, want: []string{"rbind", "nodev", "noexec", "nosuid", "rnodev", "rnoexec", "rnosuid", "rprivate"}},
		{name: "an already confined volume", mount: &api.Mount{Destination: "/cfg", Type: "bind", Source: volumes + "kubernetes.io~secret/cfg", Options: confined}},
		{name: "an emptyDir", mount: volumeMount("/cache", volumes+"kubernetes.io~empty-dir/cache")},
		{name: "the pod's hosts file", mount: volumeMount("/etc/hosts", "/var/lib/kubelet/pods/pod-uid/etc-hosts"), want: confined},
		{name: "a host path to the pod's volumes", mount: volumeMount("/pod", "/var/lib/kubelet/pods/pod-uid/volumes"), want: confined},
		{name: "a volume placeholder", mount: volumeMount("/mnt/c8s-data/c8s-volumes/app", volumes+"kubernetes.io~empty-dir/c8s-volume-app")},
		{name: "another pod's volume", mount: volumeMount("/cfg", "/var/lib/kubelet/pods/other/volumes/kubernetes.io~configmap/cfg")},
		{name: "a ConfigMap in an exempt namespace", namespace: "kube-system", mount: volumeMount("/cfg", volumes+"kubernetes.io~configmap/cfg")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			al := anyAllowlist(map[string]string{pushDigestA: "app"})
			al.Workloads["w-"+pushDigestA[len("sha256:"):][:12]].Containers[0].Mounts = allowlist.MountPolicy{Policy: allowlist.PolicyAny}
			p, _ := newCachedPlugin(&config{Allowlist: allowlistConfig{Base: al}, Policy: policyConfig{Mode: ModeFailClosed}}, al)
			p.SetReady()
			namespace := tc.namespace
			if namespace == "" {
				namespace = "tenant"
			}
			pod := makePod(namespace, "pod")
			pod.Uid = "pod-uid"
			ctr := makeCtrWithImage(pod.Id, "app", "registry/repo@"+pushDigestA)
			ctr.Mounts = []*api.Mount{tc.mount}
			adjustment, _, err := p.CreateContainer(t.Context(), pod, ctr)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == nil {
				if len(adjustment.GetMounts()) != 0 {
					t.Fatalf("adjusted mounts %v, want none", adjustment.GetMounts())
				}
				return
			}
			if len(adjustment.GetMounts()) != 1 {
				t.Fatalf("adjusted mounts %v, want one replacement", adjustment.GetMounts())
			}
			got := adjustment.GetMounts()[0]
			if got.Destination != tc.mount.Destination || got.Source != tc.mount.Source || got.Type != tc.mount.Type || !slices.Equal(got.Options, tc.want) {
				t.Fatalf("replacement %v, want %s from %s with options %v", got, tc.mount.Destination, tc.mount.Source, tc.want)
			}
			if !ConfinedVolumeOptions(got.Options) {
				t.Fatalf("the runtime wrapper's floor would refuse options %v", got.Options)
			}
		})
	}
}

// A node bind at a volume's destination leaves that volume no replacement.
func TestNodeBindLeavesNoReplacementAtItsDestination(t *testing.T) {
	t.Parallel()
	node := readOnlyBind("/run/node/pins", "/etc/c8s/pins")
	replacement := withConfinementOptions(volumeMount("/etc/c8s/pins", "/var/lib/kubelet/pods/pod-uid/volumes/kubernetes.io~configmap/pins"))
	adjustment := withConfinedVolumes(&api.ContainerAdjustment{Mounts: []*api.Mount{node}}, []*api.Mount{replacement})
	if mounts := adjustment.GetMounts(); len(mounts) != 1 || mounts[0] != node {
		t.Fatalf("adjusted mounts %v, want the node bind alone", mounts)
	}
}

// volumeMount is a pod volume as the CRI hands it to the container.
func volumeMount(destination, source string) *api.Mount {
	return &api.Mount{Destination: destination, Type: "bind", Source: source, Options: []string{"rbind", "rprivate", "ro"}}
}
