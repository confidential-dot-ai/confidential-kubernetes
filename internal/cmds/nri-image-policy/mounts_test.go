package nriimagepolicy

import (
	"testing"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/volume"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

type fixedStorage allowlist.MountStorage

func (s fixedStorage) Inspect(string) allowlist.MountStorage { return allowlist.MountStorage(s) }

func TestMountObserverBindsSourcesToCurrentPodAndSandbox(t *testing.T) {
	t.Parallel()
	pod := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
	ctr := &api.Container{Name: "app", PodSandboxId: pod.Id, Mounts: []*api.Mount{
		{Source: kubeletRoot + "/pods/pod-a/etc-hosts", Destination: "/etc/hosts"},
		{Source: kubeletRoot + "/pods/pod-b/etc-hosts", Destination: "/etc/hosts"},
		{Source: containerdRoots[0] + "/io.containerd.grpc.v1.cri/sandboxes/sandbox-a/hostname", Destination: "/etc/hostname"},
		{Source: containerdRoots[0] + "/io.containerd.grpc.v1.cri/sandboxes/sandbox-b/resolv.conf", Destination: "/etc/resolv.conf"},
	}}
	got := newMountObserver(fixedStorage(allowlist.MountMemory), enforcerMounts{}).Observe(pod, ctr)
	want := []allowlist.MountClass{allowlist.MountPlatform, allowlist.MountHost, allowlist.MountPlatform, allowlist.MountHost}
	for j := range want {
		if got[j].Class != want[j] {
			t.Errorf("mount %d class = %q, want %q", j, got[j].Class, want[j])
		}
	}
}

func TestMountObserverClassifiesOnlyCurrentPodEmptyDir(t *testing.T) {
	t.Parallel()
	pod := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
	ctr := &api.Container{Name: "app", PodSandboxId: pod.Id, Mounts: []*api.Mount{
		{Source: kubeletRoot + "/pods/pod-a/volumes/" + emptyDirPlugin + "/cache", Destination: "/cache"},
		{Source: kubeletRoot + "/pods/pod-b/volumes/" + emptyDirPlugin + "/cache", Destination: "/stolen"},
		{Source: kubeletRoot + "/pods/pod-a/volumes/" + emptyDirPlugin + "/cache/subdir", Destination: "/subpath"},
	}}
	got := newMountObserver(fixedStorage(allowlist.MountEncrypted), enforcerMounts{}).Observe(pod, ctr)
	if got[0].Class != allowlist.MountEmptyDir || got[0].Storage != allowlist.MountEncrypted {
		t.Fatalf("same-pod emptyDir = %+v", got[0])
	}
	if got[1].Class != allowlist.MountHost || got[1].Storage != allowlist.MountUnknown {
		t.Errorf("other-pod mount = %+v, want fail-closed host/unknown", got[1])
	}
	if got[2].Class != allowlist.MountEmptyDir || got[2].Storage != allowlist.MountEncrypted {
		t.Errorf("same-pod emptyDir descendant = %+v, want emptyDir/encrypted", got[2])
	}
}

// A mount observation retains its readOnly access mode.
func TestMountObserverRetainsEmptyDirReadOnlyEvidence(t *testing.T) {
	t.Parallel()
	pod := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
	for _, tc := range []struct {
		name     string
		options  []string
		readOnly bool
	}{
		{"last read-only", []string{"rbind", "rw", "ro"}, true},
		{"last writable", []string{"rbind", "ro", "rw"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctr := &api.Container{Mounts: []*api.Mount{{Type: "bind", Source: kubeletRoot + "/pods/pod-a/volumes/" + emptyDirPlugin + "/c8s-certs", Destination: workloadclaims.MemberCertDir, Options: tc.options}}}
			got := newMountObserver(fixedStorage(allowlist.MountMemory), enforcerMounts{}).Observe(pod, ctr)
			if len(got) != 1 || got[0].ReadOnly != tc.readOnly {
				t.Fatalf("read-only mount evidence = %+v, want %v", got, tc.readOnly)
			}
		})
	}
}

// An exact rule binds a mount to the volume the node names, so that name is
// the volume the kubelet staged it from and not the last segment of the
// source: a mount of a directory inside another volume names that other
// volume, whatever its path ends in.
func TestMountObserverNamesTheVolumeBehindAMount(t *testing.T) {
	t.Parallel()
	pod := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
	ctr := &api.Container{Name: "app", PodSandboxId: pod.Id, Mounts: []*api.Mount{
		{Source: kubeletRoot + "/pods/pod-a/volumes/" + emptyDirPlugin + "/acme-tls", Destination: "/etc/c8s-acme-tls"},
		{Source: kubeletRoot + "/pods/pod-a/volumes/" + emptyDirPlugin + "/acme-key/acme-tls", Destination: "/etc/c8s-acme-tls"},
		{Source: kubeletRoot + "/pods/pod-a/volumes/kubernetes.io~secret/public-tls", Destination: "/mnt/c8s-data/public-tls"},
		{Source: kubeletRoot + "/pods/pod-a/volume-subpaths/cache/app/0", Destination: "/sub"},
	}}
	observer := newMountObserver(fixedStorage(allowlist.MountMemory), enforcerMounts{})
	observer.origins = fakeOrigins{
		paths:   map[string]mountOrigin{kubeletRoot + "/pods/pod-a/volume-subpaths/cache/app/0": {"0:22", "/sub"}},
		volumes: map[string][]mountOrigin{"cache": {{"0:22", "/"}}},
	}
	got := observer.Observe(pod, ctr)
	want := []string{"acme-tls", "acme-key", "public-tls", "cache"}
	for i := range want {
		if got[i].Volume != want[i] {
			t.Errorf("mount %d (%s) names the volume %q, want %q", i, got[i].Destination, got[i].Volume, want[i])
		}
	}
}

func TestMountObserverClassifiesVolumePlaceholdersAsData(t *testing.T) {
	t.Parallel()
	pod := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
	for _, storage := range []allowlist.MountStorage{allowlist.MountMemory, allowlist.MountEncrypted, allowlist.MountUnknown} {
		t.Run(string(storage), func(t *testing.T) {
			for _, tc := range []struct {
				podUID string
				volume string
				class  allowlist.MountClass
			}{
				{"pod-a", volume.KubeVolumeName("weights"), allowlist.MountData},
				{"pod-a", volume.KubeVolumeName("weights") + "/subdir", allowlist.MountData},
				{"pod-b", volume.KubeVolumeName("weights"), allowlist.MountHost},
				{"pod-a", "c8s-certs", allowlist.MountEmptyDir},
				{"pod-a", "cache/" + volume.KubeVolumeName("weights"), allowlist.MountEmptyDir},
			} {
				ctr := &api.Container{Name: "app", PodSandboxId: pod.Id, Mounts: []*api.Mount{{
					Source:      kubeletRoot + "/pods/" + tc.podUID + "/volumes/" + emptyDirPlugin + "/" + tc.volume,
					Destination: "/models",
				}}}
				got := newMountObserver(fixedStorage(storage), enforcerMounts{}).Observe(pod, ctr)
				wantStorage := storage
				if tc.class == allowlist.MountHost {
					wantStorage = allowlist.MountUnknown
				}
				if len(got) != 1 || got[0].Class != tc.class || got[0].Storage != wantStorage {
					t.Fatalf("%s/%s observed = %+v; want %s/%s", tc.podUID, tc.volume, got, tc.class, wantStorage)
				}
			}
		})
	}
}

func TestMountObserverBindsSubpathToPodAndContainer(t *testing.T) {
	t.Parallel()
	pod := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
	ctr := &api.Container{Name: "app", PodSandboxId: pod.Id, Mounts: []*api.Mount{
		{Source: kubeletRoot + "/pods/pod-a/volume-subpaths/config/app/0", Destination: "/config"},
		{Source: kubeletRoot + "/pods/pod-a/volume-subpaths/config/other/0", Destination: "/stolen"},
		{Source: kubeletRoot + "/pods/pod-b/volume-subpaths/config/app/0", Destination: "/foreign"},
	}}
	observer := newMountObserver(fixedStorage(allowlist.MountEncrypted), enforcerMounts{})
	observer.origins = fakeOrigins{
		paths:   map[string]mountOrigin{kubeletRoot + "/pods/pod-a/volume-subpaths/config/app/0": {"0:22", "/sub"}},
		volumes: map[string][]mountOrigin{"config": {{"0:22", "/"}}},
	}
	got := observer.Observe(pod, ctr)
	if got[0].Class != allowlist.MountData || got[0].Storage != allowlist.MountEncrypted {
		t.Fatalf("current container subpath = %+v", got[0])
	}
	for i := 1; i < len(got); i++ {
		if got[i].Class != allowlist.MountHost || got[i].Storage != allowlist.MountUnknown {
			t.Errorf("foreign subpath %d = %+v, want host/unknown", i, got[i])
		}
	}
}

func TestMountObserverRejectsUncleanAndLookalikePaths(t *testing.T) {
	t.Parallel()
	pod := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
	ctr := &api.Container{PodSandboxId: pod.Id, Mounts: []*api.Mount{
		{Source: kubeletRoot + "/pods/pod-a/x/../etc-hosts", Destination: "/etc/hosts"},
		{Source: "/tmp/io.containerd.grpc.v1.cri/sandboxes/sandbox-a/hostname", Destination: "/etc/hostname"},
	}}
	for _, got := range newMountObserver(nil, enforcerMounts{}).Observe(pod, ctr) {
		if got.Class != allowlist.MountHost {
			t.Errorf("lookalike classified as %q", got.Class)
		}
	}
}

func TestHostMountSourceAndAccess(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, source    string
		options         []string
		readOnly, valid bool
	}{
		{"read-only", "/etc/service", []string{"rbind", "ro"}, true, true},
		{"writable", "/etc/service", []string{"bind", "rw"}, false, true},
		{"last read-only", "/etc/service", []string{"rw", "ro"}, true, true},
		{"last writable", "/etc/service", []string{"ro", "rw"}, false, true},
		{"recursive writable", "/etc/service", []string{"ro", "rrw"}, true, false},
		// runc applies the recursive attribute after the ro remount, so the
		// mount stays writable below the top whatever comes later.
		{"recursive writable before read-only", "/etc/service", []string{"rbind", "rrw", "ro"}, false, false},
		{"recursive read-only", "/etc/service", []string{"rro"}, false, false},
		{"relative bind", "service", []string{"bind"}, false, false},
		{"unclean", "/etc/../service", []string{"bind"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctr := &api.Container{Mounts: []*api.Mount{{Type: "bind", Source: tc.source, Destination: "/config", Options: tc.options}}}
			got := newMountObserver(nil, enforcerMounts{}).Observe(&api.PodSandbox{}, ctr)
			if len(got) != 1 || got[0].Class != allowlist.MountHost {
				t.Fatalf("host bind disappeared: %+v", got)
			}
			if (got[0].HostSourceDigest != "") != tc.valid || got[0].ReadOnly != tc.readOnly {
				t.Fatalf("unexpected host evidence: %+v", got[0])
			}
		})
	}
}

func TestMountObserverClassifiesItsOwnSocketDirAsPlatform(t *testing.T) {
	t.Parallel()
	const socketDir = "/run/nri-image-policy"
	injected := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a", Annotations: map[string]string{workloadclaims.AnnotationInjected: "true"}}
	plain := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
	mount := func(src string, options ...string) *api.Mount {
		return &api.Mount{Source: src, Destination: workloadclaims.SidecarSocketDir, Type: "bind", Options: options}
	}
	for _, tc := range []struct {
		name  string
		pod   *api.PodSandbox
		ctr   string
		dir   string
		m     *api.Mount
		class allowlist.MountClass
	}{
		{"attest consumer", injected, workloadclaims.AttestContainerName, socketDir, mount(socketDir, "rbind", "ro"), allowlist.MountPlatform},
		{"injected sidecar", injected, workloadclaims.VolumeContainerName, socketDir, mount(socketDir, "rbind", "ro"), allowlist.MountPlatform},
		{"application container", injected, "app", socketDir, mount(socketDir, "rbind", "ro"), allowlist.MountHost},
		{"pod not injected", plain, workloadclaims.AttestContainerName, socketDir, mount(socketDir, "rbind", "ro"), allowlist.MountHost},
		{"another source", injected, workloadclaims.AttestContainerName, socketDir, mount("/var/run/other", "rbind", "ro"), allowlist.MountHost},
		{"writable", injected, workloadclaims.AttestContainerName, socketDir, mount(socketDir, "rbind", "rw"), allowlist.MountHost},
		{"ro then rw", injected, workloadclaims.AttestContainerName, socketDir, mount(socketDir, "rbind", "ro", "rw"), allowlist.MountHost},
		{"rw then ro", injected, workloadclaims.AttestContainerName, socketDir, mount(socketDir, "rbind", "rw", "ro"), allowlist.MountPlatform},
		{"ro then rrw", injected, workloadclaims.AttestContainerName, socketDir, mount(socketDir, "rbind", "ro", "rrw"), allowlist.MountHost},
		{"inventory disabled", injected, workloadclaims.AttestContainerName, "", mount(socketDir, "rbind", "ro"), allowlist.MountHost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctr := &api.Container{Name: tc.ctr, PodSandboxId: "sandbox-a", Mounts: []*api.Mount{tc.m}}
			got := newMountObserver(fixedStorage(allowlist.MountMemory), enforcerMounts{socketDir: tc.dir}).Observe(tc.pod, ctr)
			if len(got) != 1 || got[0].Class != tc.class {
				t.Fatalf("observed = %+v, want %s", got, tc.class)
			}
			if tc.class == allowlist.MountPlatform && !got[0].ReadOnly {
				t.Fatalf("platform socket mount = %+v, want read-only", got[0])
			}
		})
	}
}

// The service-account path holds whatever volume the pod spec puts there, so
// a container receives it only where its entry declares it.
func TestServiceAccountVolumeNeedsADeclaration(t *testing.T) {
	t.Parallel()
	serviceAccount := &api.Mount{
		Source:      kubeletRoot + "/pods/pod-a/volumes/kubernetes.io~projected/kube-api-access-chosen-by-the-pod",
		Destination: allowlist.ServiceAccountDestination,
		Options:     []string{"rbind", "ro"},
	}
	config := &api.Mount{
		Source:      kubeletRoot + "/pods/pod-a/volumes/kubernetes.io~configmap/config",
		Destination: "/mnt/c8s-data/config",
		Options:     []string{"rbind", "ro"},
	}
	for _, tc := range []struct {
		mounts   string
		observed []*api.Mount
		admitted bool
	}{
		{`{"policy": "deny"}`, []*api.Mount{serviceAccount}, false},
		{`{"policy": "deny", "serviceAccount": true}`, []*api.Mount{serviceAccount}, true},
		{`{"policy": "exact", "rules": [{"destination": "/mnt/c8s-data/config", "kind": "data"}]}`, []*api.Mount{serviceAccount, config}, false},
		{`{"policy": "exact", "rules": [{"destination": "/mnt/c8s-data/config", "kind": "data"}], "serviceAccount": true}`, []*api.Mount{serviceAccount, config}, true},
	} {
		if got := appEntry(t, tc.mounts).Diff(observedApp(tc.observed...)).Describes(); got != tc.admitted {
			t.Errorf("mounts %s admit %d mounts with the service-account volume = %v, want %v", tc.mounts, len(tc.observed), got, tc.admitted)
		}
	}
}

// observedApp is a running container of testDigest with mounts as the node observes them.
func observedApp(mounts ...*api.Mount) []allowlist.RunningContainer {
	pod := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
	app := &api.Container{Name: "app", PodSandboxId: pod.Id, Mounts: mounts}
	observed := newMountObserver(fixedStorage(allowlist.MountMemory), enforcerMounts{}).Observe(pod, app)
	return []allowlist.RunningContainer{{Digest: testDigest, Argv: []string{}, Mounts: observed}}
}

// appEntry is an entry admitting testDigest under any argv and the given mounts policy.
func appEntry(t *testing.T, mounts string) *allowlist.Workload {
	t.Helper()
	entry, err := allowlist.ParseWorkloadJSON([]byte(`{"containers": [{"digest": "` + testDigest + `", "command": {"policy": "any"}, "args": {"policy": "any"}, "mounts": ` + mounts + `}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

func TestMountOriginWithin(t *testing.T) {
	t.Parallel()
	volume := mountOrigin{"0:21", "/lib/kubelet/pods/p/volumes/kubernetes.io~empty-dir/c"}
	for _, tc := range []struct {
		name   string
		o      mountOrigin
		parent mountOrigin
		want   bool
	}{
		{"same root", volume, volume, true},
		{"below", mountOrigin{"0:21", volume.root + "/sub"}, volume, true},
		{"lookalike sibling", mountOrigin{"0:21", volume.root + "x"}, volume, false},
		{"parent", mountOrigin{"0:21", "/lib/kubelet/pods/p/volumes/kubernetes.io~empty-dir"}, volume, false},
		{"other device", mountOrigin{"0:22", volume.root}, volume, false},
		{"below a filesystem root", mountOrigin{"0:22", "/any"}, mountOrigin{"0:22", "/"}, true},
		{"no device", mountOrigin{"", "/x"}, mountOrigin{"", "/"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.o.within(tc.parent); got != tc.want {
				t.Fatalf("%+v.within(%+v) = %v, want %v", tc.o, tc.parent, got, tc.want)
			}
		})
	}
}

// fakeOrigins answers origins from fixed maps: paths by path, volumes by name.
type fakeOrigins struct {
	paths   map[string]mountOrigin
	volumes map[string][]mountOrigin
}

func (f fakeOrigins) Origin(path string) (mountOrigin, bool) {
	o, ok := f.paths[path]
	return o, ok
}

func (f fakeOrigins) VolumeOrigins(_, volume string) []mountOrigin {
	return f.volumes[volume]
}

func subpathSource(volume string) string {
	return kubeletRoot + "/pods/pod-a/volume-subpaths/" + volume + "/app/0"
}

// A subPath is the pod's data only when its bind comes out of one of the
// pod's own volumes: the kubelet stages every subPath under the pod's
// directory, a hostPath one included.
func TestMountObserverClassifiesSubpathByItsBacking(t *testing.T) {
	t.Parallel()
	const diskEmptyDir = "/lib/kubelet/pods/pod-a/volumes/kubernetes.io~empty-dir/cache"
	origins := fakeOrigins{
		paths: map[string]mountOrigin{
			subpathSource("host"):        {"0:30", "/containerd"},
			subpathSource("elsewhere"):   {"0:30", "/containerd"},
			subpathSource("memory"):      {"0:22", "/sub"},
			subpathSource("disk"):        {"0:21", diskEmptyDir + "/sub"},
			subpathSource("lookalike"):   {"0:21", diskEmptyDir + "x/sub"},
			subpathSource("configmap"):   {"0:21", "/lib/kubelet/pods/pod-a/volumes/kubernetes.io~configmap/configmap/..2026_12_04/app.conf"},
			subpathSource("projected"):   {"0:23", "/..2026_12_04/token"},
			subpathSource("volumed"):     {"253:3", "/models"},
			subpathSource("node-parent"): {"0:21", "/lib/kubelet/pods/pod-a/volumes"},
		},
		volumes: map[string][]mountOrigin{
			"elsewhere":   {{"0:22", "/"}},
			"memory":      {{"0:22", "/"}},
			"disk":        {{"0:21", diskEmptyDir}},
			"lookalike":   {{"0:21", diskEmptyDir}},
			"configmap":   {{"0:21", "/lib/kubelet/pods/pod-a/volumes/kubernetes.io~configmap/configmap"}},
			"projected":   {{"0:23", "/"}},
			"volumed":     {{"253:3", "/"}},
			"node-parent": {{"0:21", diskEmptyDir}},
			"unreadable":  {{"0:22", "/"}},
		},
	}
	for _, tc := range []struct {
		volume string
		class  allowlist.MountClass
	}{
		{"host", allowlist.MountHost},
		{"elsewhere", allowlist.MountHost},
		{"memory", allowlist.MountData},
		{"disk", allowlist.MountData},
		{"lookalike", allowlist.MountHost},
		{"configmap", allowlist.MountData},
		{"projected", allowlist.MountData},
		{"volumed", allowlist.MountData},
		{"node-parent", allowlist.MountHost},
		{"unreadable", allowlist.MountHost},
	} {
		t.Run(tc.volume, func(t *testing.T) {
			pod := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
			ctr := &api.Container{Name: "app", PodSandboxId: pod.Id, Mounts: []*api.Mount{
				{Source: subpathSource(tc.volume), Destination: "/sub", Type: "bind", Options: []string{"rbind", "rw"}},
			}}
			observer := newMountObserver(fixedStorage(allowlist.MountMemory), enforcerMounts{})
			observer.origins = origins
			got := observer.Observe(pod, ctr)
			if len(got) != 1 || got[0].Class != tc.class {
				t.Fatalf("Observe(subPath of %s) = %+v, want class %s", tc.volume, got, tc.class)
			}
		})
	}
}

// Only kubelet-filled plugins hold the pod's own data under its volumes
// directory: a local PV's directory is a bind of a node path.
func TestMountObserverClassifiesVolumesByPlugin(t *testing.T) {
	t.Parallel()
	pod := &api.PodSandbox{Id: "sandbox-a", Uid: "pod-a"}
	for _, tc := range []struct {
		volume string
		class  allowlist.MountClass
	}{
		{"kubernetes.io~secret/tls", allowlist.MountData},
		{"kubernetes.io~configmap/config", allowlist.MountData},
		{"kubernetes.io~projected/bundle", allowlist.MountData},
		{"kubernetes.io~downward-api/labels", allowlist.MountData},
		{"kubernetes.io~csi/pv-1/mount", allowlist.MountData},
		{"kubernetes.io~local-volume/pv-1", allowlist.MountHost},
		{"kubernetes.io~nfs/pv-1", allowlist.MountHost},
	} {
		t.Run(tc.volume, func(t *testing.T) {
			ctr := &api.Container{Name: "app", PodSandboxId: pod.Id, Mounts: []*api.Mount{
				{Source: kubeletRoot + "/pods/pod-a/volumes/" + tc.volume, Destination: "/data", Type: "bind"},
			}}
			got := newMountObserver(fixedStorage(allowlist.MountMemory), enforcerMounts{}).Observe(pod, ctr)
			if len(got) != 1 || got[0].Class != tc.class {
				t.Fatalf("Observe(%s) = %+v, want class %s", tc.volume, got, tc.class)
			}
		})
	}
}

func TestClassifyBundleMountTreatsASubpathAsHost(t *testing.T) {
	t.Parallel()
	m := &api.Mount{Source: subpathSource("cache"), Destination: "/sub", Type: "bind", Options: []string{"rbind", "rw"}}
	if class, ok := ClassifyBundleMount("pod-a", "sandbox-a", "app", m); !ok || class != allowlist.MountHost {
		t.Fatalf("ClassifyBundleMount(subPath) = %q, %v; want host", class, ok)
	}
}
