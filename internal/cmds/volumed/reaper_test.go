package volumed

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// livenessFor answers per pod UID.
type livenessFor struct {
	live map[string]bool
	err  error
}

func (l livenessFor) Live(pod PodCgroup) (bool, error) {
	if l.err != nil {
		return false, l.err
	}
	return l.live[pod.UID], nil
}

// Find knows the cgroup of every pod it has an answer for, live or not.
func (l livenessFor) Find(podUID string) (PodCgroup, bool, error) {
	if l.err != nil {
		return PodCgroup{}, false, l.err
	}
	_, known := l.live[podUID]
	return testPod(podUID), known, nil
}

// togglingLiveness answers whatever it is currently set to, so a test can move a
// pod between sweeps.
type togglingLiveness struct {
	live bool
	err  error
}

func (l *togglingLiveness) Live(PodCgroup) (bool, error) {
	if l.err != nil {
		return false, l.err
	}
	return l.live, nil
}

func (l *togglingLiveness) Find(string) (PodCgroup, bool, error) {
	return PodCgroup{}, false, errors.New("a pod with a cgroup path is not searched for")
}

// openerWithVolumes opens one volume per name for testPodUID.
func openerWithVolumes(t *testing.T, ops *fakeOps, names ...string) *Opener {
	t.Helper()
	root, base := kubeletTree(t)
	for _, n := range names {
		if err := os.Mkdir(filepath.Join(base, KubeVolumeName(n)), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", n, err)
		}
	}
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}
	for _, n := range names {
		req := testRequest(t)
		req.Name = n
		req.Blob.Name = n
		if err := o.Open(t.Context(), req); err != nil {
			t.Fatalf("open %s: %v", n, err)
		}
	}
	return o
}

func TestSweepTearsDownAGonePod(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := openerWithVolumes(t, ops, "weights", "datasets")

	r := &Reaper{Opener: o, Liveness: livenessFor{live: map[string]bool{}}, ConfirmGone: 1}
	if got := r.Sweep(t.Context()); got != 2 {
		t.Fatalf("swept %d volumes, want 2", got)
	}
	if o.heldCount() != 0 {
		t.Fatalf("opener holds %d mounts after the sweep", o.heldCount())
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
}

func TestSweepLeavesALivePodAlone(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := openerWithVolumes(t, ops, "weights")

	r := &Reaper{Opener: o, Liveness: livenessFor{live: map[string]bool{testPodUID: true}}}
	if got := r.Sweep(t.Context()); got != 0 {
		t.Fatalf("swept %d volumes from a live pod", got)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want 1", o.heldCount())
	}
}

// Unmounting on a failed lookup would pull volumes out from under running
// workloads. The next sweep retries anyway.
func TestSweepLeavesVolumesOpenWhenLivenessIsUnknown(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := openerWithVolumes(t, ops, "weights")

	r := &Reaper{Opener: o, Liveness: livenessFor{err: errors.New("cgroup root unreadable")}}
	if got := r.Sweep(t.Context()); got != 0 {
		t.Fatalf("swept %d volumes on an unanswered lookup", got)
	}
	if o.heldCount() != 1 {
		t.Fatal("an unanswered liveness lookup tore down a volume")
	}
}

// Only the gone pod's volumes go.
func TestSweepIsPerPod(t *testing.T) {
	t.Parallel()
	const other = "99999999-8888-7777-6666-555555555555"
	ops := newOps()
	root, base := kubeletTree(t)
	otherBase := filepath.Join(root, "pods", other, emptyDirSubdir)
	if err := os.MkdirAll(otherBase, 0o755); err != nil {
		t.Fatalf("mkdir other pod: %v", err)
	}
	for dir, name := range map[string]string{base: "weights", otherBase: "datasets"} {
		if err := os.Mkdir(filepath.Join(dir, KubeVolumeName(name)), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
	}
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}

	for name, uid := range map[string]string{"weights": testPodUID, "datasets": other} {
		req := testRequest(t)
		req.Name, req.Pod = name, testPod(uid)
		req.Blob.Name = name
		if err := o.Open(t.Context(), req); err != nil {
			t.Fatalf("open %s: %v", name, err)
		}
	}

	r := &Reaper{Opener: o, Liveness: livenessFor{live: map[string]bool{other: true}}, ConfirmGone: 1}
	if got := r.Sweep(t.Context()); got != 1 {
		t.Fatalf("swept %d volumes, want 1", got)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want the surviving pod's 1", o.heldCount())
	}
}

func TestSweepIsIdempotent(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := openerWithVolumes(t, ops, "weights")
	r := &Reaper{Opener: o, Liveness: livenessFor{live: map[string]bool{}}, ConfirmGone: 1}

	if got := r.Sweep(t.Context()); got != 1 {
		t.Fatalf("first sweep closed %d", got)
	}
	if got := r.Sweep(t.Context()); got != 0 {
		t.Fatalf("second sweep closed %d, want 0", got)
	}
}

// A volume torn down under a live pod never comes back, so one sweep finding
// the cgroup empty is not enough to act on.
func TestSweepConfirmsGoneBeforeTearingDown(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := openerWithVolumes(t, ops, "weights")
	r := &Reaper{Opener: o, Liveness: livenessFor{live: map[string]bool{}}}

	if got := r.Sweep(t.Context()); got != 0 {
		t.Fatalf("first sweep closed %d, want 0 pending confirmation", got)
	}
	if o.heldCount() != 1 {
		t.Fatal("an unconfirmed sweep tore down a volume")
	}
	if got := r.Sweep(t.Context()); got != 1 {
		t.Fatalf("confirming sweep closed %d, want 1", got)
	}
}

// A pod that is empty for one sweep and populated the next is mid-restart, not
// gone, and the count it accrued must not carry.
func TestSweepForgetsAPodThatComesBack(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := openerWithVolumes(t, ops, "weights")
	liveness := &togglingLiveness{}
	r := &Reaper{Opener: o, Liveness: liveness}

	r.Sweep(t.Context()) // gone once
	liveness.live = true
	r.Sweep(t.Context()) // back
	liveness.live = false
	if got := r.Sweep(t.Context()); got != 0 {
		t.Fatalf("sweep closed %d after the pod came back; the count was carried", got)
	}
	if o.heldCount() != 1 {
		t.Fatal("a pod that came back lost its volume")
	}
}

// An unanswered lookup neither confirms nor forgets, so the sweep after it still
// needs its own confirmation.
func TestSweepCarriesTheCountAcrossAnUnansweredLookup(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := openerWithVolumes(t, ops, "weights")
	liveness := &togglingLiveness{}
	r := &Reaper{Opener: o, Liveness: liveness}

	r.Sweep(t.Context()) // gone once
	liveness.err = errors.New("cgroup root unreadable")
	if got := r.Sweep(t.Context()); got != 0 {
		t.Fatalf("sweep closed %d on an unanswered lookup", got)
	}
	liveness.err = nil
	if got := r.Sweep(t.Context()); got != 1 {
		t.Fatalf("sweep closed %d, want the carried count to confirm", got)
	}
}

func TestSweepIsANoopWithoutDependencies(t *testing.T) {
	t.Parallel()
	if got := (&Reaper{}).Sweep(context.Background()); got != 0 {
		t.Fatalf("swept %d with nothing configured", got)
	}
}

func TestRunSweepsUntilContextIsDone(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := openerWithVolumes(t, ops, "weights")
	r := &Reaper{Opener: o, Liveness: livenessFor{live: map[string]bool{}}, Interval: time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()

	deadline := time.After(2 * time.Second)
	for o.heldCount() != 0 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatal("the reaper never tore down the gone pod")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	<-done
}

// Pods reports each pod once, whatever it holds.
func TestPodsAreDistinct(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := openerWithVolumes(t, ops, "weights", "datasets")
	if got := o.Pods(); len(got) != 1 || got[0].UID != testPodUID {
		t.Fatalf("pods = %v, want one entry", got)
	}
}

func TestClosePodIgnoresAnEmptyUID(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := openerWithVolumes(t, ops, "weights")
	if got := o.ClosePod(t.Context(), ""); got != 0 {
		t.Fatalf("closed %d volumes for an empty pod uid", got)
	}
	if o.heldCount() != 1 {
		t.Fatal("an empty pod uid tore down a volume")
	}
}

// A pod whose cgroup is gone is gone; anything else is an error, so the sweep
// leaves the volume alone.
func TestCgroupLivenessReadsTheCgroupTree(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	pod := testPod(testPodUID)
	if err := os.MkdirAll(filepath.Join(root, pod.Path), 0o755); err != nil {
		t.Fatalf("mkdir pod slice: %v", err)
	}

	live := CgroupLiveness{Root: root}
	ok, err := live.Live(pod)
	if err != nil || !ok {
		t.Fatalf("live = %v, %v; want true, nil", ok, err)
	}

	if err := os.Remove(filepath.Join(root, pod.Path)); err != nil {
		t.Fatalf("remove pod slice: %v", err)
	}
	ok, err = live.Live(pod)
	if err != nil || ok {
		t.Fatalf("gone = %v, %v; want false, nil", ok, err)
	}
}

// A volume rebuilt for a pod whose cgroup was not found has no path to watch.
// The reaper looks for the pod by its UID, and collects the volume only once
// the tree has twice shown no cgroup for it.
func TestSweepLooksForThePodOfAVolumeRebuiltWithoutItsCgroup(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		liveness livenessFor
		closed   int
	}{
		{name: "no cgroup for the pod", liveness: livenessFor{live: map[string]bool{}}, closed: 1},
		{name: "the pod is found alive", liveness: podIsThere, closed: 0},
		{name: "the pod's cgroup is found empty", liveness: livenessFor{live: map[string]bool{testPodUID: false}}, closed: 1},
		{name: "the search fails", liveness: livenessFor{err: errors.New("cgroup tree is unreadable")}, closed: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newOps()
			restarted := openAndLoseTheRecord(t, ops, testOpener(t, ops), testRequest(t))
			mustAdopt(t, restarted, livenessFor{live: map[string]bool{}})
			if pods := restarted.Pods(); len(pods) != 1 || pods[0].Path != "" {
				t.Fatalf("pods = %+v, want the pod held without a cgroup path", pods)
			}

			r := &Reaper{Opener: restarted, Liveness: tc.liveness}
			if n := r.Sweep(t.Context()); n != 0 {
				t.Fatalf("the first sweep closed %d volumes, want it to wait for a second", n)
			}
			if n := r.Sweep(t.Context()); n != tc.closed {
				t.Fatalf("the second sweep closed %d volumes, want %d", n, tc.closed)
			}
		})
	}
}

const secondPodUID = "99999999-8888-7777-6666-555555555555"

// cgroupTree makes the named cgroups beneath a root.
func cgroupTree(t *testing.T, cgroups ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, cgroup := range cgroups {
		if err := os.MkdirAll(filepath.Join(root, cgroup), 0o755); err != nil {
			t.Fatalf("mkdir cgroup: %v", err)
		}
	}
	return root
}

// The runtime names a pod's cgroup after the pod's UID, spelled as its cgroup
// driver spells it.
func TestCgroupLivenessFindsAPodsCgroupByItsUID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		cgroup string
	}{
		{
			name:   "systemd driver",
			cgroup: "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + strings.ReplaceAll(testPodUID, "-", "_") + ".slice",
		},
		{
			name:   "cgroupfs driver",
			cgroup: "kubepods/besteffort/pod" + testPodUID,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := cgroupTree(t, tc.cgroup, "kubepods/pod"+secondPodUID, "system.slice/containerd.service")
			live := CgroupLiveness{Root: root}

			pod, found, err := live.Find(testPodUID)
			if err != nil || !found || pod.UID != testPodUID {
				t.Fatalf("find = %+v, %v, %v; want the pod's cgroup", pod, found, err)
			}
			if alive, err := live.Live(pod); err != nil || !alive {
				t.Fatalf("live at the cgroup found = %v, %v; want true", alive, err)
			}
			if _, found, err := live.Find("00000000-0000-0000-0000-000000000000"); err != nil || found {
				t.Fatalf("find of a pod with no cgroup = %v, %v; want none", found, err)
			}
		})
	}
}

// A pod can make cgroups beneath its own and name one after another pod. That
// one must not stand in for the other pod's.
func TestCgroupLivenessFindIgnoresACgroupBeneathAnotherPods(t *testing.T) {
	t.Parallel()
	root := cgroupTree(t, "kubepods/pod"+secondPodUID+"/pod"+testPodUID)
	if _, found, err := (CgroupLiveness{Root: root}).Find(testPodUID); err != nil || found {
		t.Fatalf("find = %v, %v; want no cgroup for the pod", found, err)
	}
}

// The reaper unmounts a volume on "no cgroup", so a tree that cannot be
// trusted to show the pod is an error instead.
func TestCgroupLivenessFindRefusesATreeItCannotAnswerFrom(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		root string
	}{
		{
			name: "no pod's cgroup in sight",
			root: cgroupTree(t, "system.slice/containerd.service"),
		},
		{
			name: "two cgroups for the pod",
			root: cgroupTree(t, "cpu/kubepods/pod"+testPodUID, "memory/kubepods/pod"+testPodUID),
		},
		{
			name: "no tree",
			root: filepath.Join(t.TempDir(), "absent"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if pod, found, err := (CgroupLiveness{Root: tc.root}).Find(testPodUID); err == nil {
				t.Fatalf("find = %+v, %v; want an error", pod, found)
			}
		})
	}
}

// A pod recorded without a cgroup path cannot be judged, so it is an error
// rather than a silent teardown.
func TestCgroupLivenessRefusesAPathlessPod(t *testing.T) {
	t.Parallel()
	if _, err := (CgroupLiveness{Root: t.TempDir()}).Live(PodCgroup{UID: testPodUID}); err == nil {
		t.Fatal("a pod with no cgroup path was judged")
	}
}

// A stat that fails for any reason other than "not there" is unanswered, not a
// teardown signal.
func TestCgroupLivenessReportsAnUnreadablePath(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	pod := testPod(testPodUID)
	// A file where the tree expects a directory: stat of anything beneath it
	// fails with ENOTDIR rather than ENOENT.
	blocker := filepath.Join(root, "kubepods.slice")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	if _, err := (CgroupLiveness{Root: root}).Live(pod); err == nil {
		t.Fatal("an unreadable cgroup path reported the pod gone")
	}
}

// A cgroup root that is not mounted must not read as every pod having exited.
func TestCgroupLivenessRefusesAnAbsentRoot(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "never-mounted")
	if _, err := (CgroupLiveness{Root: root}).Live(testPod(testPodUID)); err == nil {
		t.Fatal("an unmounted cgroup root reported the pod gone")
	}
}

// The slice outlives the pod — kubelet holds it until the volumes this daemon
// has mounted are cleaned up — so an empty one is the pod being gone.
func TestCgroupLivenessReadsPopulation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	pod := testPod(testPodUID)
	slice := filepath.Join(root, pod.Path)
	if err := os.MkdirAll(slice, 0o755); err != nil {
		t.Fatalf("mkdir pod slice: %v", err)
	}
	events := filepath.Join(slice, "cgroup.events")

	for _, tc := range []struct {
		name    string
		content string
		want    bool
	}{
		{"populated", "populated 1\nfrozen 0\n", true},
		{"empty", "populated 0\nfrozen 0\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(events, []byte(tc.content), 0o644); err != nil {
				t.Fatalf("write cgroup.events: %v", err)
			}
			got, err := (CgroupLiveness{Root: root}).Live(pod)
			if err != nil {
				t.Fatalf("live: %v", err)
			}
			if got != tc.want {
				t.Fatalf("live = %v, want %v", got, tc.want)
			}
		})
	}
}

// A cgroup.events with no populated field answers nothing, so the volume stays.
func TestCgroupLivenessRefusesEventsWithoutPopulation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	pod := testPod(testPodUID)
	slice := filepath.Join(root, pod.Path)
	if err := os.MkdirAll(slice, 0o755); err != nil {
		t.Fatalf("mkdir pod slice: %v", err)
	}
	if err := os.WriteFile(filepath.Join(slice, "cgroup.events"), []byte("frozen 0\n"), 0o644); err != nil {
		t.Fatalf("write cgroup.events: %v", err)
	}
	if _, err := (CgroupLiveness{Root: root}).Live(pod); err == nil {
		t.Fatal("a cgroup.events with no populated field judged the pod")
	}
}

func TestCgroupLivenessDefaultsItsRoot(t *testing.T) {
	t.Parallel()
	if got := (CgroupLiveness{}).root(); got != DefaultCgroupRoot {
		t.Fatalf("root = %q, want %q", got, DefaultCgroupRoot)
	}
}

// The reaper and server fall back to package defaults rather than panicking on
// a zero value.
func TestZeroValuesFallBackToDefaults(t *testing.T) {
	t.Parallel()
	if got := (&Reaper{}).interval(); got != DefaultReapInterval {
		t.Errorf("interval = %v, want %v", got, DefaultReapInterval)
	}
	if got := (&Reaper{}).confirmGone(); got != DefaultConfirmGone {
		t.Errorf("confirmGone = %v, want %v", got, DefaultConfirmGone)
	}
	if (&Reaper{}).logger() == nil {
		t.Error("reaper has no logger")
	}
	if (&Server{}).logger() == nil {
		t.Error("server has no logger")
	}
}
