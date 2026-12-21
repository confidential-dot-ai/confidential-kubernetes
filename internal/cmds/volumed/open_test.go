package volumed

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/volume"
)

// closeVolume tears down one held volume and does not close the pod's other volumes.
func (o *Opener) closeVolume(ctx context.Context, podUID, name string) {
	o.mu.Lock()
	m := o.takeHeldVolume(podUID, name)
	o.mu.Unlock()
	if m != nil {
		o.finishClose(ctx, m)
	}
}

// heldCount reports how many volumes o currently holds.
func (o *Opener) heldCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	held := 0
	for _, m := range o.mounts {
		if m.held() {
			held++
		}
	}
	return held
}

// fakeOps records every privileged call and can be told to fail one step.
type fakeOps struct {
	mu     sync.Mutex
	calls  []string
	failOn string
	// alsoFailOn fails these steps too, so a step and its undo can fail
	// together.
	alsoFailOn []string
	// kernelErr is what asking the kernel about a mapping returns, and
	// mountedErr what looking at a mount target returns.
	kernelErr  error
	mountedErr error

	cryptOpen, verityOpen, mounted map[string]bool

	// cryptLower and verityLower record the device each mapping was stacked
	// on, and mountSource the device mounted at each target.
	cryptLower, verityLower, mountSource map[string]string

	// cryptRO records the read-only flag each crypt mapping was opened with,
	// and mounts the (fsType, readOnly) of each Mount call.
	cryptRO map[string]bool
	mounts  []mountCall

	// honorCtx makes every op fail once its context is done.
	honorCtx bool
	// afterCryptOpen fires once the first privileged step has landed,
	// beforeUnmount as a teardown starts and afterCryptClose once it has
	// removed the key, so an open can be raced against each.
	afterCryptOpen  func()
	beforeUnmount   func()
	afterCryptClose func()
}

// errMappingExists is device-mapper refusing a second mapping of one name.
var errMappingExists = errors.New("device already exists")

// mountCall records what one Mount was asked to do.
type mountCall struct {
	source, fsType string
	readOnly       bool
}

func newOps() *fakeOps {
	return &fakeOps{
		cryptOpen:   map[string]bool{},
		verityOpen:  map[string]bool{},
		cryptLower:  map[string]string{},
		verityLower: map[string]string{},
		mountSource: map[string]string{},
		mounted:     map[string]bool{},
		cryptRO:     map[string]bool{},
	}
}

// ctxErr mirrors the real ops, which shell out to cryptsetup/veritysetup and
// so cannot do anything once their context is done. Without this the fake
// would unwind happily on a cancelled context and hide a leak.
func (f *fakeOps) ctxErr(ctx context.Context) error {
	if f.honorCtx {
		return ctx.Err()
	}
	return nil
}

func (f *fakeOps) record(op string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, op)
	if f.failOn == op || slices.Contains(f.alsoFailOn, op) {
		return errors.New(op + " failed")
	}
	return nil
}

func (f *fakeOps) CryptOpen(ctx context.Context, device, mapper string, key []byte, readOnly bool) error {
	if len(key) != volume.KeyBytes {
		return errors.New("wrong key length")
	}
	if err := f.ctxErr(ctx); err != nil {
		return err
	}
	if err := f.record("CryptOpen"); err != nil {
		return err
	}
	f.mu.Lock()
	exists := f.cryptOpen[mapper]
	if !exists {
		f.cryptOpen[mapper] = true
		f.cryptRO[mapper] = readOnly
		f.cryptLower[mapper] = device
	}
	f.mu.Unlock()
	if exists {
		return errMappingExists
	}
	if f.afterCryptOpen != nil {
		f.afterCryptOpen()
	}
	return nil
}

func (f *fakeOps) CryptClose(ctx context.Context, mapper string) error {
	if err := f.ctxErr(ctx); err != nil {
		return err
	}
	if err := f.record("CryptClose"); err != nil {
		return err
	}
	f.mu.Lock()
	busy := f.inUse(mapper)
	if !busy {
		delete(f.cryptOpen, mapper)
		delete(f.cryptLower, mapper)
	}
	f.mu.Unlock()
	if busy {
		return errors.New("device is busy")
	}
	if f.afterCryptClose != nil {
		f.afterCryptClose()
	}
	return nil
}

func (f *fakeOps) VerityOpen(ctx context.Context, lower, mapper string, _ volume.Verity) error {
	if err := f.ctxErr(ctx); err != nil {
		return err
	}
	if err := f.record("VerityOpen"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.verityOpen[mapper] {
		return errMappingExists
	}
	f.verityOpen[mapper] = true
	f.verityLower[mapper] = lower
	return nil
}

func (f *fakeOps) VerityClose(ctx context.Context, mapper string) error {
	if err := f.ctxErr(ctx); err != nil {
		return err
	}
	if err := f.record("VerityClose"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inUse(mapper) {
		return errors.New("device is busy")
	}
	delete(f.verityOpen, mapper)
	return nil
}

// inUse reports whether a mapping is mounted or stacked on. The kernel refuses
// to close one that is. Caller holds mu.
func (f *fakeOps) inUse(mapper string) bool {
	for _, source := range f.mountSource {
		if source == devPath(mapper) {
			return true
		}
	}
	for upper, lower := range f.verityLower {
		if f.verityOpen[upper] && lower == devPath(mapper) {
			return true
		}
	}
	return false
}

// Mappings answers from what is open, the way the kernel does: a mapping is
// listed until something closes it.
func (f *fakeOps) Mappings(ctx context.Context) ([]string, error) {
	if err := f.ctxErr(ctx); err != nil {
		return nil, err
	}
	if err := f.record("ListMappings"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for name := range f.cryptOpen {
		out = append(out, name)
	}
	for name := range f.verityOpen {
		out = append(out, name)
	}
	// The kernel lists every consumer's targets, not only ours.
	out = append(out, "control", "rootvg-swap")
	sort.Strings(out)
	return out, nil
}

func (f *fakeOps) MappingOf(_ context.Context, mapper string) (Mapping, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.kernelErr != nil {
		return Mapping{}, false, f.kernelErr
	}
	if f.cryptOpen[mapper] {
		crypt := Mapping{
			Dev:      fakeDev(devPath(mapper)),
			Lower:    f.cryptLower[mapper],
			ReadOnly: f.cryptRO[mapper],
		}
		return crypt, true, nil
	}
	if f.verityOpen[mapper] {
		verity := Mapping{
			Dev:      fakeDev(devPath(mapper)),
			Lower:    f.verityLower[mapper],
			ReadOnly: true,
		}
		return verity, true, nil
	}
	return Mapping{}, false, nil
}

func (f *fakeOps) MountedDevice(_ context.Context, target string) (uint64, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mountedErr != nil {
		return 0, false, f.mountedErr
	}
	if !f.mounted[target] {
		return fakeDev(f.mountSource[filepath.Dir(target)]), false, nil
	}
	return fakeDev(f.mountSource[target]), true, nil
}

// fakeDev is the device number the fake gives the device at path.
func fakeDev(path string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(path))
	return h.Sum64()
}

func (f *fakeOps) MountRO(ctx context.Context, source string, target *os.File, fsType string) error {
	return f.mount(ctx, "MountRO", source, target, fsType, true)
}

func (f *fakeOps) MountRW(ctx context.Context, source string, target *os.File, fsType string) error {
	return f.mount(ctx, "MountRW", source, target, fsType, false)
}

func (f *fakeOps) mount(ctx context.Context, op, source string, target *os.File, fsType string, readOnly bool) error {
	if err := f.ctxErr(ctx); err != nil {
		return err
	}
	if err := f.record(op); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// The kernel resolves /proc/self/fd/N to the directory it names, so the
	// mount lands at the real path — which is what teardown unmounts.
	f.mounted[target.Name()] = true
	f.mountSource[target.Name()] = source
	f.mounts = append(f.mounts, mountCall{source: source, fsType: fsType, readOnly: readOnly})
	return nil
}

func (f *fakeOps) Unmount(ctx context.Context, target string) error {
	if f.beforeUnmount != nil {
		f.beforeUnmount()
	}
	if err := f.ctxErr(ctx); err != nil {
		return err
	}
	if err := f.record("Unmount"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.mounted, target)
	delete(f.mountSource, target)
	return nil
}

// leaked reports device-mapper targets or mounts left behind. A leaked crypt
// target holds the key in kernel memory with nothing owning it.
func (f *fakeOps) leaked() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.cryptOpen), len(f.verityOpen), len(f.mounted)
}

func (f *fakeOps) sequence() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, ",")
}

func testOpener(t *testing.T, ops DeviceOps) *Opener {
	t.Helper()
	root, base := kubeletTree(t)
	if err := os.Mkdir(filepath.Join(base, KubeVolumeName("weights")), 0o755); err != nil {
		t.Fatalf("mkdir volume dir: %v", err)
	}
	return &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}
}

func testRequest(t *testing.T) Request {
	t.Helper()
	blob, err := volume.NewBlob("weights", volumeKey(), volume.Verity{
		RootHash:   strings.Repeat("ab", 32),
		Salt:       strings.Repeat("cd", 16),
		DataBlocks: 4,
		HashOffset: 4 * volume.VerityBlockSize,
	})
	if err != nil {
		t.Fatalf("blob: %v", err)
	}
	return Request{Pod: testPod(testPodUID), Name: "weights", Device: "/dev/disk/by-id/virtio-c8s-vol-weights", Blob: blob}
}

// testPod is a pod as the kernel would report it: the UID naming its kubelet
// directory, and the systemd-driver slice that disappears when it goes.
func testPod(uid string) PodCgroup {
	return PodCgroup{
		UID:  uid,
		Path: "/kubepods.slice/kubepods-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice",
	}
}

func volumeKey() []byte {
	k := make([]byte, volume.KeyBytes)
	for i := range k {
		k[i] = byte(i)
	}
	return k
}

func TestOpenRunsTheStepsInOrder(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}
	if got := ops.sequence(); got != "CryptOpen,VerityOpen,MountRO" {
		t.Fatalf("sequence = %q", got)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want 1", o.heldCount())
	}
	m := ops.mounts[0]
	if m.fsType != fsTypeErofs || !m.readOnly {
		t.Errorf("mount = %+v, want read-only erofs", m)
	}
	if !strings.HasSuffix(m.source, "c8s-verity-"+testPodUID+"-weights") {
		t.Errorf("mount source = %q, want the verity device", m.source)
	}
	if !ops.cryptRO["c8s-crypt-"+testPodUID+"-weights"] {
		t.Error("immutable volume's crypt mapping was not opened read-only")
	}
}

// Every step that completed must be undone when a later one fails, or the
// device-mapper targets are left holding the key with no owner.
func TestOpenUnwindsEveryCompletedStepOnFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ failOn, wantSeq string }{
		{"CryptOpen", "CryptOpen"},
		{"VerityOpen", "CryptOpen,VerityOpen,CryptClose"},
		{"MountRO", "CryptOpen,VerityOpen,MountRO,VerityClose,CryptClose"},
	} {
		ops := newOps()
		ops.failOn = tc.failOn
		o := testOpener(t, ops)

		if err := o.Open(t.Context(), testRequest(t)); err == nil {
			t.Fatalf("%s: open succeeded despite failure", tc.failOn)
		}
		if got := ops.sequence(); got != tc.wantSeq {
			t.Errorf("%s: sequence = %q, want %q", tc.failOn, got, tc.wantSeq)
		}
		if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
			t.Errorf("%s: leaked crypt=%d verity=%d mounts=%d", tc.failOn, c, v, m)
		}
		if o.heldCount() != 0 {
			t.Errorf("%s: a failed open was recorded as a mount", tc.failOn)
		}
	}
}

// A volume's stack is the crypt mapping unless it is unencrypted, then the
// verity mapping unless it is mutable.
func TestAVolumesLayersAreItsCryptMappingThenItsVerityMapping(t *testing.T) {
	t.Parallel()
	crypt := mapperName(cryptKind, testPodUID, "weights")
	verity := mapperName(verityKind, testPodUID, "weights")
	for _, tc := range []struct {
		name                 string
		mutable, unencrypted bool
		want                 []string
	}{
		{
			name: "immutable",
			want: []string{crypt, verity},
		},
		{
			name:    "mutable",
			mutable: true,
			want:    []string{crypt},
		},
		{
			name:        "unencrypted",
			unencrypted: true,
			want:        []string{verity},
		},
	} {
		m := &mount{
			pod:         testPod(testPodUID),
			name:        "weights",
			mutable:     tc.mutable,
			unencrypted: tc.unencrypted,
		}
		var got []string
		for _, l := range m.layers() {
			got = append(got, l.mapper())
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: layers = %v, want %v, the device's first", tc.name, got, tc.want)
		}
	}
}

// closeLayers tries every layer, top first, and reports the base layer's close.
func TestClosingLayersGoesTopFirstAndReportsWhetherTheBaseClosed(t *testing.T) {
	t.Parallel()
	stack := []layer{
		cryptMapping{name: mapperName(cryptKind, testPodUID, "weights")},
		verityMapping{name: mapperName(verityKind, testPodUID, "weights")},
	}
	for _, tc := range []struct {
		name   string
		failOn string
		want   bool
	}{
		{
			name: "both close",
			want: true,
		},
		{
			name:   "the top refuses",
			failOn: "VerityClose",
			want:   true,
		},
		{
			name:   "the base refuses",
			failOn: "CryptClose",
			want:   false,
		},
	} {
		ops := newOps()
		ops.failOn = tc.failOn
		o := &Opener{Ops: ops}
		if got := o.closeLayers(t.Context(), stack); got != tc.want {
			t.Errorf("%s: closeLayers = %v, want %v", tc.name, got, tc.want)
		}
		if got, want := ops.sequence(), "VerityClose,CryptClose"; got != want {
			t.Errorf("%s: steps = %q, want %q", tc.name, got, want)
		}
	}
}

// kubelet restarts a native sidecar for the pod's life, so it re-sends its
// request; an identical one must not open a second mapping.
func TestOpenIsIdempotentForAnIdenticalRequest(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testRequest(t)

	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("repeat open: %v", err)
	}
	if got := ops.sequence(); got != "CryptOpen,VerityOpen,MountRO" {
		t.Fatalf("repeat re-ran privileged steps: %q", got)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want 1", o.heldCount())
	}
}

// Without this the volume NAME is the credential — and a name is a label in a
// host-written annotation, so any pod reaching the socket would be handed the
// plaintext once one entitled pod had opened it.
func TestOpenRefusesAWrongKeyForAnOpenVolume(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("first open: %v", err)
	}

	other := testRequest(t)
	wrong := make([]byte, volume.KeyBytes)
	blob, err := volume.NewBlob("weights", wrong, *other.Blob.Verity)
	if err != nil {
		t.Fatalf("blob: %v", err)
	}
	other.Blob = blob

	if err := o.Open(t.Context(), other); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("got %v, want ErrNotAuthorized", err)
	}
	if got := ops.sequence(); got != "CryptOpen,VerityOpen,MountRO" {
		t.Fatalf("a refused caller reached the privileged steps: %q", got)
	}
}

func testMutableRequest(t *testing.T) Request {
	t.Helper()
	blob, err := volume.NewMutableBlob("weights", volumeKey())
	if err != nil {
		t.Fatalf("blob: %v", err)
	}
	return Request{Pod: testPod(testPodUID), Name: "weights", Device: "/dev/disk/by-id/virtio-c8s-vol-weights", Blob: blob}
}

// A mutable volume mounts the crypt device itself, writable ext4 — there is no
// verity layer to open.
func TestOpenMutableMountsTheCryptDeviceWritable(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	if err := o.Open(t.Context(), testMutableRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}
	if got := ops.sequence(); got != "CryptOpen,MountRW" {
		t.Fatalf("sequence = %q, want no verity step", got)
	}
	m := ops.mounts[0]
	if m.fsType != fsTypeExt4 || m.readOnly {
		t.Errorf("mount = %+v, want writable ext4", m)
	}
	if !strings.HasSuffix(m.source, "c8s-crypt-"+testPodUID+"-weights") {
		t.Errorf("mount source = %q, want the crypt device", m.source)
	}
	if ops.cryptRO["c8s-crypt-"+testPodUID+"-weights"] {
		t.Error("mutable volume's crypt mapping was opened read-only")
	}
}

// Close on a mutable mount must not touch a verity layer that never existed.
func TestCloseMutableSkipsVerity(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testMutableRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	o.closeVolume(t.Context(), req.Pod.UID, req.Name)
	if got := ops.sequence(); !strings.HasSuffix(got, "Unmount,CryptClose") {
		t.Fatalf("teardown order = %q", got)
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
}

// The mode is part of the commitment: the same key presented in the other mode
// is a different volume, not a repeat request.
func TestOpenRefusesAModeFlipOnAnOpenVolume(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if err := o.Open(t.Context(), testMutableRequest(t)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("immutable then mutable: got %v, want ErrNotAuthorized", err)
	}

	ops2 := newOps()
	o2 := testOpener(t, ops2)
	if err := o2.Open(t.Context(), testMutableRequest(t)); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if err := o2.Open(t.Context(), testRequest(t)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("mutable then immutable: got %v, want ErrNotAuthorized", err)
	}
}

// conflictTree builds the kubelet volume dirs for two pods, each able to hold
// weights, and the first able to hold datasets too.
func conflictTree(t *testing.T) (root, otherUID string) {
	t.Helper()
	root, base := kubeletTree(t)
	for _, n := range []string{"weights", "datasets"} {
		if err := os.Mkdir(filepath.Join(base, KubeVolumeName(n)), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", n, err)
		}
	}
	otherUID = "99999999-8888-7777-6666-555555555555"
	otherBase := filepath.Join(root, "pods", otherUID, emptyDirSubdir)
	if err := os.MkdirAll(filepath.Join(otherBase, KubeVolumeName("weights")), 0o755); err != nil {
		t.Fatalf("mkdir other pod: %v", err)
	}
	return root, otherUID
}

// Two writable mounts of one device corrupt the filesystem, and a writable
// mount under read-only readers corrupts what they read: if either side is
// mutable, one device backs one mount. This is the double-mount a rolling
// update of a single-device workload would otherwise hit.
func TestMutableOpenIsExclusivePerDevice(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}

	if err := o.Open(t.Context(), testMutableRequest(t)); err != nil {
		t.Fatalf("first open: %v", err)
	}

	// Same pod, different name, same device.
	samePod := testMutableRequest(t)
	samePod.Name = "datasets"
	samePod.Blob.Name = "datasets"
	if err := o.Open(t.Context(), samePod); !errors.Is(err, ErrVolumeInUse) {
		t.Errorf("second mutable open, same pod: got %v, want ErrVolumeInUse", err)
	}

	// Another pod, same device.
	otherPod := testMutableRequest(t)
	otherPod.Pod = testPod(otherUID)
	if err := o.Open(t.Context(), otherPod); !errors.Is(err, ErrVolumeInUse) {
		t.Errorf("second mutable open, other pod: got %v, want ErrVolumeInUse", err)
	}

	// A read-only open of the same device is refused too.
	ro := testRequest(t)
	ro.Pod = testPod(otherUID)
	if err := o.Open(t.Context(), ro); !errors.Is(err, ErrVolumeInUse) {
		t.Errorf("immutable open over a mutable one: got %v, want ErrVolumeInUse", err)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want only the first", o.heldCount())
	}
}

// The mirror image: a device held mutable refuses every later open, whichever
// mode the later one asks for.
func TestImmutableOpenRefusesAMutableHolderOfTheSameDevice(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}

	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("first open: %v", err)
	}
	mutable := testMutableRequest(t)
	mutable.Pod = testPod(otherUID)
	if err := o.Open(t.Context(), mutable); !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("got %v, want ErrVolumeInUse", err)
	}
}

// Read-only mounts of one device share it as they always have.
func TestImmutableOpensShareADevice(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}

	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("first open: %v", err)
	}
	other := testRequest(t)
	other.Pod = testPod(otherUID)
	if err := o.Open(t.Context(), other); err != nil {
		t.Fatalf("second immutable open: %v", err)
	}
	if o.heldCount() != 2 {
		t.Fatalf("opener holds %d mounts, want 2", o.heldCount())
	}
}

// Exclusivity is per device, not per daemon: two mutable volumes on distinct
// devices open side by side.
func TestMutableOpensOnDistinctDevicesCoexist(t *testing.T) {
	t.Parallel()
	root, _ := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}

	if err := o.Open(t.Context(), testMutableRequest(t)); err != nil {
		t.Fatalf("first open: %v", err)
	}
	second := testMutableRequest(t)
	second.Name = "datasets"
	second.Blob.Name = "datasets"
	second.Device = "/dev/disk/by-id/virtio-c8s-vol-datasets"
	if err := o.Open(t.Context(), second); err != nil {
		t.Fatalf("second open: %v", err)
	}
	if o.heldCount() != 2 {
		t.Fatalf("opener holds %d mounts, want 2", o.heldCount())
	}
}

// Closing one volume leaves the pod's other volumes open.
func TestClosingOneVolumeLeavesThePodsOtherVolumesOpen(t *testing.T) {
	t.Parallel()
	root, _ := conflictTree(t)
	ops := newOps()
	o := &Opener{
		Ops:     ops,
		Targets: KubeletTargets{Root: root},
	}
	first := testMutableRequest(t)
	second := testMutableRequest(t)
	second.Name = "datasets"
	second.Blob.Name = "datasets"
	second.Device = "/dev/disk/by-id/virtio-c8s-vol-datasets"
	for _, req := range []Request{first, second} {
		if err := o.Open(t.Context(), req); err != nil {
			t.Fatalf("open %s: %v", req.Name, err)
		}
	}

	o.closeVolume(t.Context(), first.Pod.UID, first.Name)

	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want the other volume still open", o.heldCount())
	}
	if isMapped(ops, first) || isMounted(o, ops, first) {
		t.Errorf("volume %s is still mapped or mounted, want the closed volume gone", first.Name)
	}
	if !isMapped(ops, second) || !isMounted(o, ops, second) {
		t.Errorf("volume %s is unmapped or unmounted, want the pod's other volume left open", second.Name)
	}
}

// isMapped reports whether the fake kernel has the crypt mapping of the request's volume.
func isMapped(ops *fakeOps, req Request) bool {
	return ops.cryptOpen[mapperName(cryptKind, req.Pod.UID, req.Name)]
}

// isMounted reports whether the fake kernel has the request's volume mounted.
func isMounted(o *Opener, ops *fakeOps, req Request) bool {
	return ops.mounted[o.Targets.Path(req.Pod.UID, KubeVolumeName(req.Name))]
}

// An open in flight holds its device from before its first privileged step, so
// an open arriving meanwhile is judged as it would be against a landed mount.
func TestAnOpenInFlightHoldsItsDevice(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		inFlight func(*testing.T) Request
		arriving func(*testing.T) Request
		wantErr  error
	}{
		{
			name:     "a mutable open under an immutable one",
			inFlight: testRequest,
			arriving: testMutableRequest,
			wantErr:  ErrVolumeInUse,
		},
		{
			name:     "an immutable open under a mutable one",
			inFlight: testMutableRequest,
			arriving: testRequest,
			wantErr:  ErrVolumeInUse,
		},
		{
			name:     "a mutable open under a mutable one",
			inFlight: testMutableRequest,
			arriving: testMutableRequest,
			wantErr:  ErrVolumeInUse,
		},
		{
			name:     "an immutable open under an immutable one",
			inFlight: testRequest,
			arriving: testRequest,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root, otherUID := conflictTree(t)
			ops := newOps()
			o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}
			inFlight := tc.inFlight(t)
			arriving := tc.arriving(t)
			arriving.Pod = testPod(otherUID)
			arriving.Device = inFlight.Device

			arrived := errors.New("no open arrived while the first was in flight")
			arriveWhileInFlight := func() {
				ops.afterCryptOpen = nil
				arrived = o.Open(t.Context(), arriving)
			}
			ops.afterCryptOpen = arriveWhileInFlight
			if err := o.Open(t.Context(), inFlight); err != nil {
				t.Fatalf("open in flight: %v", err)
			}
			if !errors.Is(arrived, tc.wantErr) {
				t.Fatalf("arriving open: got %v, want %v", arrived, tc.wantErr)
			}
		})
	}
}

// The device stays held while an open that will not land unwinds: its mapping
// is on the device until the unwind has closed it.
func TestAnOpenHoldsItsDeviceWhileItUnwinds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		arrange func(ops *fakeOps, o *Opener, cancel context.CancelFunc)
	}{
		{
			name: "a step failed",
			arrange: func(ops *fakeOps, _ *Opener, _ context.CancelFunc) {
				ops.failOn = "MountRW"
			},
		},
		{
			name: "the caller was cancelled",
			arrange: func(ops *fakeOps, _ *Opener, cancel context.CancelFunc) {
				ops.afterCryptOpen = cancel
			},
		},
		{
			name: "the mount could not be recorded",
			arrange: func(_ *fakeOps, o *Opener, _ context.CancelFunc) {
				recs := newRecords()
				recs.putErr = errors.New("state directory is read-only")
				o.Records = recs
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root, otherUID := conflictTree(t)
			ops := newOps()
			o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tc.arrange(ops, o, cancel)
			unwinding := testMutableRequest(t)
			arriving := testRequest(t)
			arriving.Pod = testPod(otherUID)
			arriving.Device = unwinding.Device

			arrived := errors.New("no open arrived during the unwind")
			arriveAsTheUnwindClosesTheMapping := func() {
				ops.afterCryptClose = nil
				arrived = o.Open(t.Context(), arriving)
				if o.heldCount() != 0 || len(o.Pods()) != 0 {
					t.Errorf("an open in flight is counted as held: %d mounts, pods %v", o.heldCount(), o.Pods())
				}
			}
			ops.afterCryptClose = arriveAsTheUnwindClosesTheMapping
			if err := o.Open(ctx, unwinding); err == nil {
				t.Fatal("the open landed")
			}
			if !errors.Is(arrived, ErrVolumeInUse) {
				t.Fatalf("open arriving during the unwind: got %v, want ErrVolumeInUse", arrived)
			}
		})
	}
}

// Each open in flight holds the device for itself: one that fails does not
// release it for another that is still building its mapping.
func TestAFailedOpenLeavesTheDeviceHeldByAnotherOpenInFlight(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}
	inFlight := testRequest(t)
	podWithNoVolumeDir := testPod("11111111-2222-3333-4444-555555555555")
	failing := testRequest(t)
	failing.Pod = podWithNoVolumeDir
	failing.Device = inFlight.Device
	mutable := testMutableRequest(t)
	mutable.Pod = testPod(otherUID)
	mutable.Device = inFlight.Device

	arrived := errors.New("no open arrived while the first was in flight")
	failOneOpenThenArrive := func() {
		ops.afterCryptOpen = nil
		if err := o.Open(t.Context(), failing); err == nil {
			t.Error("an open for a pod with no volume directory landed")
		}
		arrived = o.Open(t.Context(), mutable)
	}
	ops.afterCryptOpen = failOneOpenThenArrive
	if err := o.Open(t.Context(), inFlight); err != nil {
		t.Fatalf("open in flight: %v", err)
	}
	if !errors.Is(arrived, ErrVolumeInUse) {
		t.Fatalf("mutable open under an immutable open in flight: got %v, want ErrVolumeInUse", arrived)
	}
}

// The root hash is half the commitment: same key, different integrity anchor is
// a different volume.
func TestOpenRefusesADifferentRootHashForAnOpenVolume(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("first open: %v", err)
	}

	other := testRequest(t)
	v := *other.Blob.Verity
	v.RootHash = strings.Repeat("cd", 32)
	blob, err := volume.NewBlob("weights", volumeKey(), v)
	if err != nil {
		t.Fatalf("blob: %v", err)
	}
	other.Blob = blob

	if err := o.Open(t.Context(), other); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("got %v, want ErrNotAuthorized", err)
	}
}

func TestOpenCapsLiveMounts(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	o.MaxMounts = 1
	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("first open: %v", err)
	}

	// A different pod, so it is not the idempotent path.
	other := testRequest(t)
	other.Pod = testPod("99999999-8888-7777-6666-555555555555")
	if err := o.Open(t.Context(), other); !errors.Is(err, ErrTooManyMounts) {
		t.Fatalf("got %v, want ErrTooManyMounts", err)
	}
}

// Opens in flight count against the cap, so opens that run together cannot
// pass it all at once.
func TestOpensInFlightCountAgainstTheCap(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}, MaxMounts: 1}
	other := testRequest(t)
	other.Pod = testPod(otherUID)

	otherErr := errors.New("no open arrived while the first was in flight")
	arriveWhileInFlight := func() {
		ops.afterCryptOpen = nil
		otherErr = o.Open(t.Context(), other)
	}
	ops.afterCryptOpen = arriveWhileInFlight
	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open in flight: %v", err)
	}
	if !errors.Is(otherErr, ErrTooManyMounts) {
		t.Fatalf("open while another was in flight at MaxMounts 1: got %v, want ErrTooManyMounts", otherErr)
	}
}

// A volume being closed holds its slot until the close ends.
func TestAVolumeBeingClosedCountsAgainstTheCap(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}, MaxMounts: 1}
	req := testRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	other := testRequest(t)
	other.Pod = testPod(otherUID)

	duringTheClose := errors.New("no open arrived during the close")
	arriveDuringTheClose := func() {
		ops.beforeUnmount = nil
		duringTheClose = o.Open(t.Context(), other)
	}
	ops.beforeUnmount = arriveDuringTheClose
	o.ClosePod(t.Context(), req.Pod.UID)

	if !errors.Is(duringTheClose, ErrTooManyMounts) {
		t.Fatalf("open during a close at MaxMounts 1: got %v, want ErrTooManyMounts", duringTheClose)
	}
	if err := o.Open(t.Context(), other); err != nil {
		t.Fatalf("open after the close: %v", err)
	}
}

// The answer to an open of a held volume does not depend on the cap, and a
// node at its cap says so before it looks at the device.
func TestOpenJudgesARepeatThenTheCapThenTheDevice(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	o := &Opener{Ops: newOps(), Targets: KubeletTargets{Root: root}, MaxMounts: 1}
	req := testMutableRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	otherPodSameDevice := testMutableRequest(t)
	otherPodSameDevice.Pod = testPod(otherUID)
	otherPodSameDevice.Device = req.Device

	tests := []struct {
		name    string
		atCap   Request
		wantErr error
	}{
		{
			name:  "a repeat of the held volume's open",
			atCap: req,
		},
		{
			name:    "another key for the held volume",
			atCap:   wrongKeyFor(t, req),
			wantErr: ErrNotAuthorized,
		},
		{
			name:    "another pod's open of the held device",
			atCap:   otherPodSameDevice,
			wantErr: ErrTooManyMounts,
		},
	}
	for _, tc := range tests {
		if err := o.Open(t.Context(), tc.atCap); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s, at the cap: got %v, want %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestCloseTearsDownInReverse(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}

	o.closeVolume(t.Context(), req.Pod.UID, req.Name)
	if got := ops.sequence(); !strings.HasSuffix(got, "Unmount,VerityClose,CryptClose") {
		t.Fatalf("teardown order = %q", got)
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
	if o.heldCount() != 0 {
		t.Fatal("mount still recorded after close")
	}
}

// Teardown races kubelet removing the pod directory, so closing something
// already gone is not an error.
func TestCloseIsIdempotent(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	o.closeVolume(t.Context(), req.Pod.UID, req.Name)
	before := ops.sequence()
	o.closeVolume(t.Context(), req.Pod.UID, req.Name)
	if ops.sequence() != before {
		t.Fatal("closing an absent volume issued more privileged calls")
	}
}

// A failed unmount must not stop the closes of the device-mapper targets being
// tried: they are what holds the key. The kernel refuses them while the
// filesystem is mounted, so the volume stays held for the next close.
func TestTeardownContinuesPastAFailedUnmount(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	ops.failOn = "Unmount"
	before := len(ops.calls)

	o.closeVolume(t.Context(), req.Pod.UID, req.Name)
	if steps := strings.Join(ops.calls[before:], ","); steps != "Unmount,VerityClose,CryptClose" {
		t.Fatalf("teardown = %q, want every step tried after the failed unmount", steps)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want the volume kept for the next close", o.heldCount())
	}
	ops.failOn = ""
	o.closeVolume(t.Context(), req.Pod.UID, req.Name)
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("after the next close: crypt=%d verity=%d mounts=%d, want none", c, v, m)
	}
}

func TestClosePodTearsDownEveryVolumeItHolds(t *testing.T) {
	t.Parallel()
	ops := newOps()
	root, base := kubeletTree(t)
	for _, n := range []string{"weights", "datasets"} {
		if err := os.Mkdir(filepath.Join(base, KubeVolumeName(n)), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", n, err)
		}
	}
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}

	for _, n := range []string{"weights", "datasets"} {
		req := testRequest(t)
		req.Name = n
		req.Blob.Name = n
		if err := o.Open(t.Context(), req); err != nil {
			t.Fatalf("open %s: %v", n, err)
		}
	}
	if o.heldCount() != 2 {
		t.Fatalf("opener holds %d mounts, want 2", o.heldCount())
	}

	o.ClosePod(t.Context(), testPodUID)
	if o.heldCount() != 0 {
		t.Fatalf("opener holds %d mounts after pod teardown", o.heldCount())
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
}

func TestOpenRejectsMalformedRequests(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)

	bad := testRequest(t)
	bad.Name = "Weights"
	if err := o.Open(t.Context(), bad); err == nil {
		t.Error("accepted a name that is not a label")
	}

	bad = testRequest(t)
	bad.Blob.Verity.RootHash = "short"
	if err := o.Open(t.Context(), bad); err == nil {
		t.Error("accepted a blob that fails validation")
	}

	bad = testRequest(t)
	bad.Blob.Key = "not base64"
	if err := o.Open(t.Context(), bad); err == nil {
		t.Error("accepted a blob with an unusable key")
	}

	if ops.sequence() != "" {
		t.Errorf("a malformed request reached the privileged steps: %q", ops.sequence())
	}
}

// Two pods opening the same volume get their own mappings, so one pod's
// teardown cannot remove the other's.
func TestMapperNamesAreScopedPerPod(t *testing.T) {
	t.Parallel()
	a := mapperName("crypt", testPodUID, "weights")
	b := mapperName("crypt", "99999999-8888-7777-6666-555555555555", "weights")
	if a == b {
		t.Fatal("two pods share a mapper name")
	}
	if !strings.HasPrefix(a, "c8s-crypt-") {
		t.Fatalf("mapper name = %q", a)
	}
}

func TestCommitmentCoversKeyModeAndRootHash(t *testing.T) {
	t.Parallel()
	key := volumeKey()
	withHash := func(h string) volume.Blob {
		b, err := volume.NewBlob("weights", key, volume.Verity{
			RootHash: h, Salt: "cd", DataBlocks: 4, HashOffset: 4 * volume.VerityBlockSize,
		})
		if err != nil {
			t.Fatalf("blob: %v", err)
		}
		return b
	}
	base := commitmentFor(key, withHash(strings.Repeat("aa", 32)))
	if commitmentFor(key, withHash(strings.Repeat("bb", 32))) == base {
		t.Error("commitment ignores the root hash")
	}
	other := make([]byte, volume.KeyBytes)
	if commitmentFor(other, withHash(strings.Repeat("aa", 32))) == base {
		t.Error("commitment ignores the key")
	}
	mutable, err := volume.NewMutableBlob("weights", key)
	if err != nil {
		t.Fatalf("mutable blob: %v", err)
	}
	if commitmentFor(key, mutable) == base {
		t.Error("commitment ignores the mode")
	}
}

func TestZeroClearsTheBuffer(t *testing.T) {
	t.Parallel()
	b := []byte{1, 2, 3}
	zero(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte %d = %d", i, v)
		}
	}
}

// A fetcher whose request deadline expires mid-open cancels the context the
// open is running on. Unwinding on that context cannot remove what the open
// already created — cryptsetup needs a live one — so the mapper name leaks and
// every retry fails with "Device <name> already exists", which is terminal:
// the fetcher retries for its whole budget and the pod never gets its volume.
func TestOpenUnwindsAfterTheCallerContextIsCancelled(t *testing.T) {
	t.Parallel()
	ops := newOps()
	ops.honorCtx = true
	ops.failOn = "VerityOpen"
	o := testOpener(t, ops)

	ctx, cancel := context.WithCancel(t.Context())
	// Cancel the moment the first privileged step lands, the way a deadline
	// expiring mid-open does.
	ops.afterCryptOpen = cancel

	if err := o.Open(ctx, testRequest(t)); err == nil {
		t.Fatal("open succeeded despite a cancelled context")
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Errorf("leaked crypt=%d verity=%d mounts=%d after a cancelled open", c, v, m)
	}
}

// A node reboot, or a volumed that died before it could record an open, leaves
// mappings no record covers. Nothing else on a node reaps them, and until they
// go they hold the backing disk open.
func TestAdoptClosesAMappingNoRecordCovers(t *testing.T) {
	t.Parallel()
	ops := newOps()
	ops.cryptOpen["c8s-crypt-podA-weights"] = true
	ops.verityOpen["c8s-verity-podA-weights"] = true

	o := testOpener(t, ops)
	o.Records = newRecords()
	got := mustAdopt(t, o, livenessFor{live: map[string]bool{"podA": true}})
	if got.Adopted != 0 {
		t.Errorf("adopted %d unrecorded mappings", got.Adopted)
	}
	if got.Closed != 2 {
		t.Errorf("closed %d mappings, want the crypt and verity pair", got.Closed)
	}
	if len(got.Stuck) != 0 {
		t.Errorf("reported %v as still in use", got.Stuck)
	}
	if len(ops.cryptOpen) != 0 || len(ops.verityOpen) != 0 {
		t.Errorf("mappings survived: crypt=%v verity=%v", ops.cryptOpen, ops.verityOpen)
	}
	// verity is stacked on crypt and holds it open, so closing crypt first
	// would fail against a real device-mapper.
	var verityAt, cryptAt = -1, -1
	for i, c := range ops.calls {
		switch c {
		case "VerityClose":
			verityAt = i
		case "CryptClose":
			cryptAt = i
		}
	}
	if verityAt < 0 || cryptAt < 0 || verityAt > cryptAt {
		t.Errorf("verity must close before the crypt device under it; calls: %v", ops.calls)
	}
}

// The kernel has the last word: a mapping something still has mounted refuses
// to close, so a workload's volume is not pulled out from under it.
func TestAdoptReportsAMappingThatRefusesToClose(t *testing.T) {
	t.Parallel()
	ops := newOps()
	ops.cryptOpen["c8s-crypt-podA-weights"] = true
	ops.verityOpen["c8s-verity-podA-weights"] = true
	ops.failOn = "VerityClose"

	o := testOpener(t, ops)
	got := mustAdopt(t, o, livenessFor{})
	if got.Closed != 1 {
		t.Errorf("closed %d, want only the crypt mapping", got.Closed)
	}
	if len(got.Stuck) != 1 || got.Stuck[0] != "c8s-verity-podA-weights" {
		t.Errorf("stuck = %v, want the verity mapping that refused", got.Stuck)
	}
	if !ops.verityOpen["c8s-verity-podA-weights"] {
		t.Error("a mapping that refused to close was reported as gone")
	}
}

// Closing by name prefix keeps it to volumes this platform opened; the node's
// other device-mapper targets are not ours to close.
func TestAdoptTouchesOnlyC8sMappings(t *testing.T) {
	t.Parallel()
	ops := newOps()
	ops.cryptOpen["luks-tenant-disk"] = true
	ops.verityOpen["c8s-verity-podA-weights"] = true

	o := testOpener(t, ops)
	got := mustAdopt(t, o, livenessFor{})
	if got.Closed != 1 {
		t.Errorf("closed %d, want only the c8s mapping", got.Closed)
	}
	if !ops.cryptOpen["luks-tenant-disk"] {
		t.Error("closed a device-mapper target this platform did not open")
	}
}

// restart is the volumed that replaces one which had volumes open: the kernel
// state and the records are what it inherits.
func restart(o *Opener, ops DeviceOps) *Opener {
	return &Opener{Ops: ops, Targets: o.Targets, Records: o.Records}
}

// mustAdopt is o.Adopt for a node whose mappings and records can be read.
func mustAdopt(t *testing.T, o *Opener, live PodLiveness) Reconciliation {
	t.Helper()
	got, err := o.Adopt(t.Context(), live)
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	return got
}

// The kernel keeps a volume mounted while volumed restarts, so the new volumed
// must keep it and tear it down when its pod goes — the pod is still using it.
func TestAdoptKeepsARecordedVolumeWhosePodIsStillThere(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	first.Records = newRecords()
	if err := first.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}

	restarted := restart(first, ops)
	got := mustAdopt(t, restarted, livenessFor{live: map[string]bool{testPodUID: true}})
	if got.Adopted != 1 || got.Closed != 0 || len(got.Stuck) != 0 {
		t.Fatalf("adopted %d, closed %d, stuck %v; want the recorded volume kept", got.Adopted, got.Closed, got.Stuck)
	}
	if c, v, m := ops.leaked(); c != 1 || v != 1 || m != 1 {
		t.Fatalf("a live pod's volume was torn down: crypt=%d verity=%d mounts=%d", c, v, m)
	}
	if restarted.heldCount() != 1 {
		t.Fatalf("the restarted daemon holds %d volumes, want the adopted one", restarted.heldCount())
	}

	reaper := &Reaper{Opener: restarted, Liveness: livenessFor{}, ConfirmGone: 1}
	if n := reaper.Sweep(t.Context()); n != 1 {
		t.Fatalf("the reaper closed %d adopted volumes once their pod had gone", n)
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Errorf("leaked crypt=%d verity=%d mounts=%d after the pod went", c, v, m)
	}
	if recs := first.Records.(*fakeRecords).all(); len(recs) != 0 {
		t.Errorf("records %+v outlived the volume", recs)
	}
}

// A pod that went while no volumed ran has nobody to post its close. Adopt
// keeps its volume, and the reaper closes it by its own rule: once it has found
// the pod gone at ConfirmGone sweeps in a row.
func TestAdoptKeepsAVolumeWhosePodHasGoneUntilTheReaperConfirmsThePodGone(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	first.Records = newRecords()
	if err := first.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}

	restarted := restart(first, ops)
	podGone := livenessFor{}
	got := mustAdopt(t, restarted, podGone)
	if got.Adopted != 1 || got.Closed != 0 || len(got.Stuck) != 0 {
		t.Fatalf("adopted %d, closed %d, stuck %v; want the volume kept for the reaper", got.Adopted, got.Closed, got.Stuck)
	}
	reaper := &Reaper{Opener: restarted, Liveness: podGone, ConfirmGone: 2}
	if n := reaper.Sweep(t.Context()); n != 0 {
		t.Fatalf("the first sweep closed %d volumes, want it to wait for a second reading", n)
	}
	if n := reaper.Sweep(t.Context()); n != 1 {
		t.Fatalf("the second sweep closed %d volumes, want the gone pod's one", n)
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Errorf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
	if recs := first.Records.(*fakeRecords).all(); len(recs) != 0 {
		t.Errorf("records %+v outlived the volume", recs)
	}
}

// A startup reading that a pod is gone may be wrong, so Adopt leaves the pod's
// volume mounted and its mappings open; only the reaper decides the pod is gone.
func TestAdoptDoesNotUnmountTheVolumeOfAPodThatReadsGone(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	first.Records = newRecords()
	req := testRequest(t)
	if err := first.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	target := first.Targets.Path(req.Pod.UID, KubeVolumeName(req.Name))

	mustAdopt(t, restart(first, ops), livenessFor{})
	if !ops.mounted[target] {
		t.Fatalf("Adopt unmounted the volume, want it left mounted; calls %s", ops.sequence())
	}
	if c, v, m := ops.leaked(); c != 1 || v != 1 || m != 1 {
		t.Fatalf("crypt=%d verity=%d mounts=%d after Adopt, want the volume left open", c, v, m)
	}
}

// A record whose mapping is gone — the node rebooted under it — is a record of
// nothing.
func TestAdoptRemovesARecordNoMappingCovers(t *testing.T) {
	t.Parallel()
	recs := newRecords()
	if err := recs.Put(testRecord()); err != nil {
		t.Fatal(err)
	}
	o := testOpener(t, newOps())
	o.Records = recs
	got := mustAdopt(t, o, livenessFor{live: map[string]bool{testPodUID: true}})
	if got.Adopted != 0 || got.Closed != 0 || len(got.Stuck) != 0 {
		t.Fatalf("adopted %d, closed %d, stuck %v", got.Adopted, got.Closed, got.Stuck)
	}
	if left := recs.all(); len(left) != 0 {
		t.Errorf("records %+v name no mapping and were kept", left)
	}
}

// A record file copied inside the state directory records its volume twice.
// The volume is still held once, so closing it tears its mapping down once.
func TestAdoptHoldsOnceAVolumeRecordedTwice(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	recs := FileRecords{Dir: t.TempDir()}
	first.Records = recs
	req := testRequest(t)
	if err := first.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	recordFileName, err := recordFile(req.Pod.UID, req.Name)
	if err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(filepath.Join(recs.Dir, recordFileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(recs.Dir, "copy-of-"+recordFileName), record, 0o600); err != nil {
		t.Fatal(err)
	}

	restarted := restart(first, ops)
	mustAdopt(t, restarted, livenessFor{live: map[string]bool{req.Pod.UID: true}})

	if restarted.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts of a volume recorded twice, want 1", restarted.heldCount())
	}
	if n := restarted.ClosePod(t.Context(), req.Pod.UID); n != 1 {
		t.Fatalf("closed %d volumes, want the 1 the pod holds", n)
	}
	if got := strings.Count(ops.sequence(), "CryptClose"); got != 1 {
		t.Fatalf("the mapping was closed %d times, want once", got)
	}
	if restarted.heldCount() != 0 {
		t.Fatalf("opener holds %d mounts after the close", restarted.heldCount())
	}
}

// A pod whose liveness cannot be answered is left alone, because a volume torn
// down under a running workload does not come back; the reaper asks again.
func TestAdoptKeepsAVolumeWhosePodLivenessIsUnknown(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	first.Records = newRecords()
	if err := first.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}

	restarted := restart(first, ops)
	got := mustAdopt(t, restarted, livenessFor{err: errors.New("cgroup root unreadable")})
	if got.Adopted != 1 || got.Closed != 0 {
		t.Fatalf("adopted %d, closed %d; want the volume kept", got.Adopted, got.Closed)
	}
}

// An adopted mapping is held with everything the open knew, so the checks that
// guard a second open still apply to it.
func TestAdoptedVolumeStillGuardsItsDevice(t *testing.T) {
	t.Parallel()
	ops := newOps()
	root, base := kubeletTree(t)
	for _, name := range []string{"weights", "cache"} {
		if err := os.Mkdir(filepath.Join(base, KubeVolumeName(name)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	first := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}, Records: newRecords()}
	mutable := testMutableRequest(t)
	if err := first.Open(t.Context(), mutable); err != nil {
		t.Fatalf("open: %v", err)
	}

	restarted := restart(first, ops)
	if got := mustAdopt(t, restarted, livenessFor{live: map[string]bool{testPodUID: true}}); got.Adopted != 1 {
		t.Fatalf("adopted %d volumes", got.Adopted)
	}

	// The same device under a second name: one writer per device, or the
	// filesystem is corrupted.
	blob, err := volume.NewMutableBlob("cache", volumeKey())
	if err != nil {
		t.Fatal(err)
	}
	second := Request{Pod: mutable.Pod, Name: "cache", Device: mutable.Device, Blob: blob}
	if err := restarted.Open(t.Context(), second); !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("got %v, want ErrVolumeInUse against an adopted mutable mount", err)
	}

	// The sidecar is restarted for its pod's life, and repeats its open.
	if err := restarted.Open(t.Context(), mutable); err != nil {
		t.Fatalf("an identical request against an adopted volume: %v", err)
	}
	if err := restarted.Open(t.Context(), wrongKeyFor(t, mutable)); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("got %v, want ErrNotAuthorized for a wrong key against an adopted volume", err)
	}
}

// wrongKeyFor is req with a key it was not opened with.
func wrongKeyFor(t *testing.T, req Request) Request {
	t.Helper()
	blob, err := volume.NewMutableBlob(req.Name, make([]byte, volume.KeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	req.Blob = blob
	return req
}

// A record is written before the caller is told the volume is open, and removed
// once it is closed.
func TestOpenRecordsTheMountAndCloseForgetsIt(t *testing.T) {
	t.Parallel()
	ops := newOps()
	recs := newRecords()
	o := testOpener(t, ops)
	o.Records = recs
	req := testRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}

	got := recs.all()
	if len(got) != 1 {
		t.Fatalf("records = %+v, want one per open volume", got)
	}
	rec := got[0]
	if rec.Pod != req.Pod || rec.Volume != req.Name || rec.Device != req.Device {
		t.Errorf("record = %+v, does not describe %+v", rec, req)
	}
	if rec.Mapper != mapperName(cryptKind, req.Pod.UID, req.Name) {
		t.Errorf("record mapper = %q", rec.Mapper)
	}
	if !strings.HasSuffix(rec.Target, KubeVolumeName(req.Name)) {
		t.Errorf("record target = %q, want the pod's volume directory", rec.Target)
	}

	o.closeVolume(t.Context(), req.Pod.UID, req.Name)
	if left := recs.all(); len(left) != 0 {
		t.Errorf("records %+v outlived the volume", left)
	}
}

// A mapping that refuses to close keeps its record: it still holds the key and
// the device, so the next volumed must find it rather than close it blind.
func TestCloseKeepsTheRecordOfAMappingThatRefusesToClose(t *testing.T) {
	t.Parallel()
	ops := newOps()
	ops.failOn = "CryptClose"
	recs := newRecords()
	o := testOpener(t, ops)
	o.Records = recs
	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}

	o.closeVolume(t.Context(), testPodUID, "weights")
	if len(recs.all()) != 1 {
		t.Errorf("the record of a mapping that refused to close was removed")
	}
	if o.heldCount() != 1 {
		t.Errorf("opener holds %d mounts, want the one that refused to close", o.heldCount())
	}
}

// An unrecorded volume is one the next volumed closes under its pod, so an open
// that cannot be recorded fails and unwinds instead.
func TestOpenFailsWhenTheMountCannotBeRecorded(t *testing.T) {
	t.Parallel()
	ops := newOps()
	recs := newRecords()
	recs.putErr = errors.New("state directory is read-only")
	o := testOpener(t, ops)
	o.Records = recs

	if err := o.Open(t.Context(), testRequest(t)); err == nil {
		t.Fatal("an open that could not be recorded succeeded")
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Errorf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
	if o.heldCount() != 0 {
		t.Errorf("an unrecorded mount was published")
	}
}

// Without its records volumed cannot tell whose a volume is, so it does not
// start, and leaves every volume as it found it.
func TestAdoptFailsAndTouchesNothingWhenTheRecordsAreUnreadable(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	first.Records = newRecords()
	if err := first.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}
	first.Records.(*fakeRecords).listErr = errors.New("state directory is unreadable")

	restarted := restart(first, ops)
	before := len(ops.calls)
	if _, err := restarted.Adopt(t.Context(), livenessFor{live: map[string]bool{testPodUID: true}}); err == nil {
		t.Fatal("adopt succeeded without the records, want an error")
	}
	if steps := strings.Join(ops.calls[before:], ","); steps != "ListMappings" {
		t.Errorf("the failed adopt ran %q, want nothing after it listed the mappings", steps)
	}
	if restarted.heldCount() != 0 {
		t.Errorf("holds %d volumes after the failed adopt, want none", restarted.heldCount())
	}
}

// Without the node's mappings volumed cannot tell which volumes are open, so it
// does not start, and leaves every volume and record as it found them.
func TestAdoptFailsAndTouchesNothingWhenTheMappingsCannotBeListed(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	recs := newRecords()
	first.Records = recs
	if err := first.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}
	ops.failOn = "ListMappings"

	restarted := restart(first, ops)
	before := len(ops.calls)
	if _, err := restarted.Adopt(t.Context(), podIsThere); err == nil {
		t.Fatal("adopt succeeded without the node's mappings, want an error")
	}
	if steps := strings.Join(ops.calls[before:], ","); steps != "ListMappings" {
		t.Errorf("the failed adopt ran %q, want nothing after the listing failed", steps)
	}
	if len(recs.all()) != 1 {
		t.Errorf("records = %+v after the failed adopt, want the volume's record kept", recs.all())
	}
}

// A start that could not read the records leaves them, so the start after it
// holds the volume with its commitment and the pod's repeated open succeeds.
func TestThePodsRepeatedOpenSucceedsAfterAStartThatCouldNotReadTheRecords(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	recs := newRecords()
	first.Records = recs
	req := testRequest(t)
	if err := first.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	recs.listErr = errors.New("state directory is unreadable")
	if _, err := restart(first, ops).Adopt(t.Context(), podIsThere); err == nil {
		t.Fatal("adopt succeeded without the records, want an error")
	}
	recs.listErr = nil

	next := restart(first, ops)
	mustAdopt(t, next, podIsThere)
	if err := next.Open(t.Context(), req); err != nil {
		t.Fatalf("the pod's identical open after the next start: %v", err)
	}
}

// A caller cancelled before its mapping lands has already posted its close, so
// the mapping must not land — it would outlive the pod with only the reaper
// behind it.
func TestOpenDoesNotLandForACancelledCaller(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	ctx, cancel := context.WithCancel(context.Background())
	ops.afterCryptOpen = cancel

	if err := o.Open(ctx, testRequest(t)); err == nil {
		t.Fatal("a cancelled open landed")
	}
	if o.heldCount() != 0 {
		t.Fatalf("opener holds %d mounts, want 0", o.heldCount())
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("cancelled open leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
}

// closeFromWithinTheOpen is the pod's close arriving while its open runs. The
// hook that calls it runs inside that open, so the close must not wait for the
// open to end: its caller has stopped waiting.
func closeFromWithinTheOpen(o *Opener, podUID string) int {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return o.ClosePod(ctx, podUID)
}

// A close that arrives while the volume's open is in flight stops that open:
// the open tears down what it built and does not publish the volume.
func TestACloseDuringAnOpenStopsTheOpen(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	recs := newRecords()
	o.Records = recs
	req := testRequest(t)

	closed := -1
	closeWhileInFlight := func() {
		closed = closeFromWithinTheOpen(o, req.Pod.UID)
	}
	ops.afterCryptOpen = closeWhileInFlight
	if err := o.Open(t.Context(), req); !errors.Is(err, errClosedWhileOpening) {
		t.Fatalf("open: got %v, want errClosedWhileOpening", err)
	}
	if closed != 0 {
		t.Fatalf("the close took %d volumes from an open in flight, want 0", closed)
	}
	if got := ops.sequence(); got != "CryptOpen,VerityOpen,MountRO,Unmount,VerityClose,CryptClose" {
		t.Fatalf("steps = %q, want the volume built and torn down", got)
	}
	if len(o.mounts) != 0 || len(o.opens) != 0 || len(recs.all()) != 0 {
		t.Fatalf("opener holds %d mounts, %d opens in flight and records %+v, want none", len(o.mounts), len(o.opens), recs.all())
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("the stopped open left crypt=%d verity=%d mounts=%d, want none", c, v, m)
	}
}

// waitForAStoppedOpen waits until a close has asked the open in flight to stop.
func waitForAStoppedOpen(t *testing.T, o *Opener) {
	t.Helper()
	stopped := func() bool {
		o.mu.Lock()
		defer o.mu.Unlock()
		return len(o.opens) == 1 && o.opens[0].stop
	}
	for deadline := time.Now().Add(5 * time.Second); !stopped(); {
		if time.Now().After(deadline) {
			t.Fatal("no close asked the open in flight to stop")
		}
		time.Sleep(time.Millisecond)
	}
}

// The close is answered only once the open it stopped has ended, so nothing of
// the pod is mounted when the kubelet starts to clean up after it.
func TestACloseWaitsForTheOpenItStoppedToEnd(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testMutableRequest(t)

	closeReturned := make(chan struct{})
	closeDuringTheOpen := func() {
		ops.afterCryptOpen = nil
		go func() {
			o.ClosePod(t.Context(), req.Pod.UID)
			close(closeReturned)
		}()
		waitForAStoppedOpen(t, o)
	}
	ops.afterCryptOpen = closeDuringTheOpen
	returnedEarly := false
	giveTheCloseTimeToReturn := func() {
		select {
		case <-closeReturned:
			returnedEarly = true
		case <-time.After(50 * time.Millisecond):
		}
	}
	ops.beforeUnmount = giveTheCloseTimeToReturn

	if err := o.Open(t.Context(), req); !errors.Is(err, errClosedWhileOpening) {
		t.Fatalf("open: got %v, want errClosedWhileOpening", err)
	}
	<-closeReturned
	if returnedEarly {
		t.Fatal("the close returned while the open it stopped still had the volume mounted")
	}
}

// A close can also arrive while the open is still finishing an earlier stuck
// close of the volume. The open then does not go on to open the volume afresh.
func TestACloseDuringTheRetryOfAStuckCloseStopsTheOpen(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testRequest(t)
	leaveStuck(t, ops, o, req)
	closeDuringTheRetry := func() {
		ops.beforeUnmount = nil
		closeFromWithinTheOpen(o, req.Pod.UID)
	}
	ops.beforeUnmount = closeDuringTheRetry

	if err := o.Open(t.Context(), req); !errors.Is(err, errClosedWhileOpening) {
		t.Fatalf("open: got %v, want errClosedWhileOpening", err)
	}
	if n := strings.Count(ops.sequence(), "CryptOpen"); n != 1 {
		t.Fatalf("crypt opens = %d, want none after the close", n)
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("the stopped open left crypt=%d verity=%d mounts=%d, want none", c, v, m)
	}
}

// An open that its pod closed meanwhile, and whose mapping refuses to close,
// leaves the volume held as stuck for the next close.
func TestAnOpenWhosePodClosedItMeanwhileKeepsAMappingThatRefusesAsStuck(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testMutableRequest(t)

	closeWhileOpening := func() {
		closeFromWithinTheOpen(o, req.Pod.UID)
	}
	ops.afterCryptOpen = closeWhileOpening
	ops.failOn = "CryptClose"
	if err := o.Open(t.Context(), req); !errors.Is(err, errClosedWhileOpening) {
		t.Fatalf("open: got %v, want errClosedWhileOpening", err)
	}
	ops.failOn = ""

	if pods := o.Pods(); len(pods) != 1 || pods[0].UID != req.Pod.UID {
		t.Fatalf("pods = %v, want the pod whose mapping refused to close", pods)
	}
	if n := o.ClosePod(t.Context(), req.Pod.UID); n != 1 {
		t.Fatalf("a later close closed %d volumes, want the stuck 1", n)
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("after the later close: crypt=%d verity=%d mounts=%d, want none", c, v, m)
	}
}

// A close of one pod does not stop another pod's open in flight.
func TestACloseOfAnotherPodLetsAnOpenInFlightLand(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}

	closeOtherPodWhileOpening := func() {
		closeFromWithinTheOpen(o, otherUID)
	}
	ops.afterCryptOpen = closeOtherPodWhileOpening
	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want the one that landed", o.heldCount())
	}
	if c, v, m := ops.leaked(); c != 1 || v != 1 || m != 1 {
		t.Fatalf("the landed volume is crypt=%d verity=%d mounts=%d, want all held", c, v, m)
	}
}

// A mapping that refuses to close keeps its record, so the device stays marked
// in use and the next close retries the teardown.
func TestCloseKeepsTheRecordOfAStuckMapping(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	if err := o.Open(context.Background(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}

	ops.failOn = "CryptClose"
	if n := o.ClosePod(context.Background(), testPodUID); n != 0 {
		t.Fatalf("a stuck close reported %d closed, want 0", n)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want the stuck 1", o.heldCount())
	}

	ops.failOn = ""
	if n := o.ClosePod(context.Background(), testPodUID); n != 1 {
		t.Fatalf("retry closed %d, want 1", n)
	}
	if o.heldCount() != 0 {
		t.Fatalf("opener holds %d mounts, want 0", o.heldCount())
	}
}

// A mapping that refuses to close still has the device, so it refuses a
// conflicting open, and its pod stays listed for the reaper to retry.
func TestAMappingThatRefusesToCloseStillHoldsItsDevice(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}
	req := testMutableRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	ops.failOn = "CryptClose"
	o.closeVolume(t.Context(), req.Pod.UID, req.Name)
	ops.failOn = ""

	other := testRequest(t)
	other.Pod = testPod(otherUID)
	other.Device = req.Device
	if err := o.Open(t.Context(), other); !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("open over a mutable mapping that refused to close: got %v, want ErrVolumeInUse", err)
	}
	if pods := o.Pods(); len(pods) != 1 || pods[0].UID != testPodUID {
		t.Fatalf("pods = %v, want the pod whose mapping refused to close", pods)
	}
}

// A volume being closed has its mapping on the device until the teardown has
// removed it, and keeps it when the teardown fails, so a conflicting open
// arriving meanwhile is refused.
func TestAVolumeBeingClosedStillHoldsItsDevice(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}
	closing := testMutableRequest(t)
	if err := o.Open(t.Context(), closing); err != nil {
		t.Fatalf("open: %v", err)
	}
	arriving := testRequest(t)
	arriving.Pod = testPod(otherUID)
	arriving.Device = closing.Device

	arrived := errors.New("no open arrived during the close")
	arriveAsTheTeardownStarts := func() {
		ops.beforeUnmount = nil
		arrived = o.Open(t.Context(), arriving)
	}
	ops.beforeUnmount = arriveAsTheTeardownStarts
	ops.failOn = "CryptClose"
	o.closeVolume(t.Context(), closing.Pod.UID, closing.Name)

	if !errors.Is(arrived, ErrVolumeInUse) {
		t.Fatalf("immutable open under a mutable volume being closed: got %v, want ErrVolumeInUse", arrived)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want only the mapping that refused to close", o.heldCount())
	}
}

// kubelet restarts the sidecar of a pod the reaper is collecting, so an open
// of the same volume can arrive while its teardown runs. The two would share
// the mapping names and the mount point, so the open is refused until the close
// has finished. Then it opens the volume afresh, with its own record.
func TestAnOpenOfAVolumeBeingClosedIsRefusedUntilTheCloseEnds(t *testing.T) {
	t.Parallel()
	ops := newOps()
	recs := newRecords()
	o := testOpener(t, ops)
	o.Records = recs
	req := testRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}

	duringTheClose := errors.New("no open arrived during the close")
	openDuringTheClose := func() {
		ops.afterCryptClose = nil
		duringTheClose = o.Open(t.Context(), req)
	}
	ops.afterCryptClose = openDuringTheClose
	o.closeVolume(t.Context(), req.Pod.UID, req.Name)

	if !errors.Is(duringTheClose, ErrVolumeInUse) {
		t.Fatalf("open during the close: got %v, want ErrVolumeInUse", duringTheClose)
	}
	if o.heldCount() != 0 || len(recs.all()) != 0 {
		t.Fatalf("after the close: %d mounts, records %+v; want none", o.heldCount(), recs.all())
	}
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open after the close: %v", err)
	}
	if left := recs.all(); len(left) != 1 {
		t.Fatalf("records = %+v, want the one for the reopened volume", left)
	}
	if c, v, m := ops.leaked(); c != 1 || v != 1 || m != 1 {
		t.Fatalf("the reopened volume is crypt=%d verity=%d mounts=%d, want all held", c, v, m)
	}
}

// leaveStuck opens req and fails its close, which leaves its mapping stuck.
func leaveStuck(t *testing.T, ops *fakeOps, o *Opener, req Request) {
	t.Helper()
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	ops.failOn = "CryptClose"
	o.closeVolume(t.Context(), req.Pod.UID, req.Name)
	ops.failOn = ""
}

// A volume whose close failed is not open: its mount point went with the
// unmount. The next open of it finishes the close, then opens it afresh.
func TestAnOpenFinishesAStuckCloseAndOpensTheVolumeAfresh(t *testing.T) {
	t.Parallel()
	ops := newOps()
	recs := newRecords()
	o := testOpener(t, ops)
	o.Records = recs
	req := testRequest(t)
	leaveStuck(t, ops, o, req)

	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open of the stuck volume: %v", err)
	}
	if c, v, m := ops.leaked(); c != 1 || v != 1 || m != 1 {
		t.Fatalf("the volume is crypt=%d verity=%d mounts=%d, want it mounted again", c, v, m)
	}
	if o.heldCount() != 1 || len(recs.all()) != 1 {
		t.Fatalf("%d mounts, records %+v; want the one reopened volume", o.heldCount(), recs.all())
	}
}

// While the mapping still refuses to close, an open of its volume fails, and no
// second mapping is built on it.
func TestAnOpenOfAVolumeWhoseCloseStillFailsIsRefused(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testRequest(t)
	leaveStuck(t, ops, o, req)
	ops.failOn = "CryptClose"

	err := o.Open(t.Context(), req)
	if err == nil || errors.Is(err, ErrNotAuthorized) || errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("open of a volume whose close still fails: got %v, want the failed close reported", err)
	}
	if n := strings.Count(ops.sequence(), "CryptOpen"); n != 1 {
		t.Fatalf("crypt opens = %d, want none on top of the stuck mapping", n)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want the stuck mapping still held", o.heldCount())
	}
}

// The pod may finish a stuck close whatever key it presents, as it may post a
// close without one. The volume then opens under the key presented.
func TestAnotherKeyFinishesAStuckCloseAndOpensUnderThatKey(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testRequest(t)
	leaveStuck(t, ops, o, req)
	otherKey := wrongKeyFor(t, req)

	if err := o.Open(t.Context(), otherKey); err != nil {
		t.Fatalf("open of the stuck volume under another key: %v", err)
	}
	if c, _, m := ops.leaked(); c != 1 || m != 1 {
		t.Fatalf("the volume is crypt=%d mounts=%d, want it mounted again", c, m)
	}
	if err := o.Open(t.Context(), req); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("the earlier key, once the volume is open under another: got %v, want ErrNotAuthorized", err)
	}
}

// An open that built its volume but does not land closes it again. When the
// mapping refuses, the volume stays held as stuck: it keeps its device, its pod
// stays listed for the reaper, and the next close of it finishes the job.
func TestAnOpenThatCannotUnwindKeepsItsMappingStuck(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		arrange func(ops *fakeOps, recs *fakeRecords, cancel context.CancelFunc)
	}{
		{
			name: "the caller was cancelled",
			arrange: func(ops *fakeOps, _ *fakeRecords, cancel context.CancelFunc) {
				ops.afterCryptOpen = cancel
			},
		},
		{
			name: "the mount could not be recorded",
			arrange: func(_ *fakeOps, recs *fakeRecords, _ context.CancelFunc) {
				recs.putErr = errors.New("state directory is read-only")
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root, otherUID := conflictTree(t)
			ops := newOps()
			recs := newRecords()
			o := &Opener{
				Ops:     ops,
				Targets: KubeletTargets{Root: root},
				Records: recs,
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tc.arrange(ops, recs, cancel)
			ops.failOn = "CryptClose"
			req := testMutableRequest(t)

			if err := o.Open(ctx, req); err == nil {
				t.Fatal("the open landed")
			}
			ops.failOn = ""

			if pods := o.Pods(); len(pods) != 1 || pods[0].UID != req.Pod.UID {
				t.Fatalf("pods = %v, want the pod whose mapping refused to close", pods)
			}
			if left := recs.all(); len(left) != 0 {
				t.Fatalf("records = %+v, want none for a volume that never opened", left)
			}
			other := testRequest(t)
			other.Pod = testPod(otherUID)
			other.Device = req.Device
			if err := o.Open(t.Context(), other); !errors.Is(err, ErrVolumeInUse) {
				t.Fatalf("open over the stuck mutable mapping: got %v, want ErrVolumeInUse", err)
			}
			if n := o.ClosePod(t.Context(), req.Pod.UID); n != 1 {
				t.Fatalf("a later close closed %d volumes, want the stuck 1", n)
			}
			if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
				t.Fatalf("after the later close: crypt=%d verity=%d mounts=%d, want none", c, v, m)
			}
		})
	}
}

// A step that fails after a mapping was made is undone. When the undo fails
// too, the mapping stays held as stuck, and the next open finishes the close
// and opens the volume.
func TestAFailedOpenThatCannotUndoKeepsItsMappingForTheNextOpen(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		request   func(*testing.T) Request
		step      string
		undo      []string
		wantCrypt int
	}{
		{
			name:      "an immutable volume whose verity cannot open",
			request:   testRequest,
			step:      "VerityOpen",
			undo:      []string{"CryptClose"},
			wantCrypt: 1,
		},
		{
			name:      "an immutable volume that cannot mount",
			request:   testRequest,
			step:      "MountRO",
			undo:      []string{"VerityClose", "CryptClose"},
			wantCrypt: 1,
		},
		{
			name:      "a mutable volume that cannot mount",
			request:   testMutableRequest,
			step:      "MountRW",
			undo:      []string{"CryptClose"},
			wantCrypt: 1,
		},
		{
			name:    "an unencrypted volume that cannot mount",
			request: testUnencryptedRequest,
			step:    "MountRO",
			undo:    []string{"VerityClose"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newOps()
			o := testOpener(t, ops)
			req := tc.request(t)
			ops.failOn = tc.step
			ops.alsoFailOn = tc.undo

			if err := o.Open(t.Context(), req); err == nil {
				t.Fatal("the open landed")
			}
			if o.heldCount() != 1 {
				t.Fatalf("opener holds %d mounts, want the mapping that could not be undone", o.heldCount())
			}
			ops.failOn = ""
			ops.alsoFailOn = nil

			if err := o.Open(t.Context(), req); err != nil {
				t.Fatalf("the next open: %v", err)
			}
			if c, _, m := ops.leaked(); c != tc.wantCrypt || m != 1 {
				t.Fatalf("the volume is crypt=%d mounts=%d, want crypt=%d mounts=1", c, m, tc.wantCrypt)
			}
		})
	}
}

// A mapping left under the volume's name, which this volumed has no mount for,
// fails the open that finds it. That open closes it, so the next one succeeds.
func TestAFailedOpenClosesAMappingLeftUnderItsName(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testRequest(t)
	ops.cryptOpen[mapperName(cryptKind, req.Pod.UID, req.Name)] = true

	if err := o.Open(t.Context(), req); err == nil {
		t.Fatal("the open landed on a mapping it did not make")
	}
	if c, _, _ := ops.leaked(); c != 0 {
		t.Fatalf("crypt mappings = %d, want the leftover closed", c)
	}
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("the next open: %v", err)
	}
}

// The kernel has the last word on a close: a mapping it no longer has is
// closed, though its close reported a failure.
func TestACloseThatFailsAfterItsMappingWentIsClosed(t *testing.T) {
	t.Parallel()
	ops := newOps()
	recs := newRecords()
	o := testOpener(t, ops)
	o.Records = recs
	req := testMutableRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	delete(ops.cryptOpen, mapperName(cryptKind, req.Pod.UID, req.Name))
	ops.failOn = "CryptClose"

	o.closeVolume(t.Context(), req.Pod.UID, req.Name)

	if o.heldCount() != 0 || len(recs.all()) != 0 {
		t.Fatalf("%d mounts, records %+v; want the volume closed and its record gone", o.heldCount(), recs.all())
	}
}

// A mapping the kernel cannot be asked about is not taken to be gone.
func TestACloseThatFailsStaysStuckWhenTheKernelCannotBeAsked(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testMutableRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	delete(ops.cryptOpen, mapperName(cryptKind, req.Pod.UID, req.Name))
	ops.failOn = "CryptClose"
	ops.kernelErr = errors.New("sysfs is unreadable")

	o.closeVolume(t.Context(), req.Pod.UID, req.Name)

	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want the volume kept as stuck", o.heldCount())
	}
}

// A volume whose close got as far as the unmount is not mounted when the next
// volumed adopts its record. It is held as stuck, so an open of it finishes
// the close and mounts it again.
func TestAdoptHoldsAsStuckARecordedVolumeThatIsNoLongerMounted(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	first.Records = newRecords()
	req := testRequest(t)
	leaveStuck(t, ops, first, req)

	restarted := restart(first, ops)
	mustAdopt(t, restarted, livenessFor{live: map[string]bool{req.Pod.UID: true}})

	if err := restarted.Open(t.Context(), req); err != nil {
		t.Fatalf("open after the restart: %v", err)
	}
	if c, v, m := ops.leaked(); c != 1 || v != 1 || m != 1 {
		t.Fatalf("the volume is crypt=%d verity=%d mounts=%d, want it mounted again", c, v, m)
	}
}

// A target that cannot be looked at is not taken to be unmounted: the volume
// may be one a workload is using, and an open would then tear it down.
func TestAdoptKeepsAsOpenARecordedVolumeItCannotLookAt(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	first.Records = newRecords()
	req := testRequest(t)
	if err := first.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	ops.mountedErr = errors.New("the target cannot be read")

	restarted := restart(first, ops)
	mustAdopt(t, restarted, livenessFor{live: map[string]bool{req.Pod.UID: true}})

	if err := restarted.Open(t.Context(), req); err != nil {
		t.Fatalf("open after the restart: %v", err)
	}
	if steps := ops.sequence(); strings.Contains(steps, "Unmount") {
		t.Fatalf("steps = %q, want the adopted volume left mounted", steps)
	}
}

// openAndLoseTheRecord opens req, then restarts volumed without its records.
func openAndLoseTheRecord(t *testing.T, ops *fakeOps, first *Opener, req Request) *Opener {
	t.Helper()
	first.Records = newRecords()
	if err := first.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	restarted := restart(first, ops)
	restarted.Records = newRecords()
	return restarted
}

var podIsThere = livenessFor{live: map[string]bool{testPodUID: true}}

// A volume whose record is lost stays mounted, and the kernel will not close
// it. volumed holds it for its pod all the same: it keeps its device, and it
// goes when the pod closes it.
func TestAdoptHoldsAMountedVolumeWhoseRecordIsLost(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	first := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}
	req := testMutableRequest(t)
	restarted := openAndLoseTheRecord(t, ops, first, req)

	got := mustAdopt(t, restarted, podIsThere)
	if got.Adopted != 1 || got.Closed != 0 || len(got.Stuck) != 0 {
		t.Fatalf("adopted %d, closed %d, stuck %v; want the mounted volume held", got.Adopted, got.Closed, got.Stuck)
	}
	if want := []string{mapperName(cryptKind, testPodUID, req.Name)}; !slices.Equal(got.WithoutCommitment, want) {
		t.Fatalf("without a commitment = %v, want %v named as held without a record", got.WithoutCommitment, want)
	}
	if pods := restarted.Pods(); len(pods) != 1 || pods[0] != testPod(testPodUID) {
		t.Fatalf("pods = %+v, want the volume's pod with its cgroup", pods)
	}
	reader := testRequest(t)
	reader.Pod = testPod(otherUID)
	if err := restarted.Open(t.Context(), reader); !errors.Is(err, ErrVolumeInUse) {
		t.Fatalf("another pod's read-only open of the device: got %v, want ErrVolumeInUse", err)
	}
	if left := restarted.Records.(*fakeRecords).all(); len(left) != 0 {
		t.Fatalf("records = %+v, want none written without a commitment", left)
	}
	if n := restarted.ClosePod(t.Context(), testPodUID); n != 1 {
		t.Fatalf("the pod's close closed %d volumes, want 1", n)
	}
}

// The kernel says what kind of volume a mapping carries: its layers, and
// whether the layer on the device is writable.
func TestAdoptRebuildsEachKindOfVolumeFromTheKernel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		request  func(*testing.T) Request
		teardown string
	}{
		{name: "immutable", request: testRequest, teardown: "Unmount,VerityClose,CryptClose"},
		{name: "mutable", request: testMutableRequest, teardown: "Unmount,CryptClose"},
		{name: "unencrypted", request: testUnencryptedRequest, teardown: "Unmount,VerityClose"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newOps()
			restarted := openAndLoseTheRecord(t, ops, testOpener(t, ops), tc.request(t))
			if got := mustAdopt(t, restarted, podIsThere); got.Adopted != 1 || len(got.Stuck) != 0 {
				t.Fatalf("adopted %d, stuck %v; want the one volume held", got.Adopted, got.Stuck)
			}
			before := len(ops.calls)

			restarted.ClosePod(t.Context(), testPodUID)

			if steps := strings.Join(ops.calls[before:], ","); steps != tc.teardown {
				t.Fatalf("teardown = %q, want %q", steps, tc.teardown)
			}
		})
	}
}

// The commitment went with the record, so volumed cannot tell whether a
// repeated open presents the key the volume was opened with. It refuses, and
// leaves the volume to the workload.
func TestAnOpenOfAVolumeRebuiltWithoutItsRecordIsRefused(t *testing.T) {
	t.Parallel()
	ops := newOps()
	req := testRequest(t)
	restarted := openAndLoseTheRecord(t, ops, testOpener(t, ops), req)
	mustAdopt(t, restarted, podIsThere)
	before := len(ops.calls)

	if err := restarted.Open(t.Context(), req); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("open: got %v, want ErrNotAuthorized", err)
	}
	if steps := ops.calls[before:]; len(steps) != 0 {
		t.Fatalf("the open ran %v on a mounted volume", steps)
	}
}

// unmountBehindVolumed takes the volume off the pod's path and leaves there
// whatever source says is mounted instead.
func unmountBehindVolumed(ops *fakeOps, o *Opener, req Request, source string) string {
	target := o.Targets.Path(req.Pod.UID, KubeVolumeName(req.Name))
	delete(ops.mounted, target)
	delete(ops.mountSource, target)
	if source != "" {
		ops.mounted[target] = true
		ops.mountSource[target] = source
	}
	return target
}

// A mapping that refuses to close, with its volume not mounted at its pod's
// path, is no open volume. It is held as stuck, and the pod's next open
// finishes its close.
func TestAVolumeRebuiltUnmountedIsClosedByItsPodsNextOpen(t *testing.T) {
	t.Parallel()
	ops := newOps()
	req := testRequest(t)
	restarted := openAndLoseTheRecord(t, ops, testOpener(t, ops), req)
	unmountBehindVolumed(ops, restarted, req, "")
	ops.failOn = "VerityClose"
	if got := mustAdopt(t, restarted, podIsThere); got.Adopted != 1 || len(got.Stuck) != 0 {
		t.Fatalf("adopted %d, stuck %v; want the volume held", got.Adopted, got.Stuck)
	}
	ops.failOn = ""

	if err := restarted.Open(t.Context(), req); err != nil {
		t.Fatalf("the pod's next open: %v", err)
	}
	if c, v, m := ops.leaked(); c != 1 || v != 1 || m != 1 {
		t.Fatalf("the volume is crypt=%d verity=%d mounts=%d, want it mounted again", c, v, m)
	}
}

// What is mounted at the pod's path is unmounted only when it is the rebuilt
// volume's own filesystem.
func TestClosingARebuiltVolumeUnmountsNothingElse(t *testing.T) {
	t.Parallel()
	ops := newOps()
	req := testRequest(t)
	restarted := openAndLoseTheRecord(t, ops, testOpener(t, ops), req)
	target := unmountBehindVolumed(ops, restarted, req, "/dev/mapper/another")
	ops.failOn = "VerityClose"
	mustAdopt(t, restarted, podIsThere)
	ops.failOn = ""

	if n := restarted.ClosePod(t.Context(), testPodUID); n != 1 {
		t.Fatalf("the pod's close closed %d volumes, want 1", n)
	}
	if !ops.mounted[target] {
		t.Fatal("the close unmounted a filesystem that is not the volume's")
	}
}

// A pod path that only sits on the volume's filesystem is no mount of it, so
// the rebuilt volume is not held as open: the pod's next open retries its close.
func TestARebuiltVolumeIsNotOpenAtAPathThatOnlySitsOnItsFilesystem(t *testing.T) {
	t.Parallel()
	ops := newOps()
	req := testRequest(t)
	restarted := openAndLoseTheRecord(t, ops, testOpener(t, ops), req)
	target := unmountBehindVolumed(ops, restarted, req, "")
	parent := filepath.Dir(target)
	ops.mounted[parent] = true
	ops.mountSource[parent] = devPath(mapperName(verityKind, testPodUID, req.Name))
	ops.failOn = "VerityClose"
	mustAdopt(t, restarted, podIsThere)
	ops.failOn = ""
	before := len(ops.calls)

	err := restarted.Open(t.Context(), req)
	if steps := ops.calls[before:]; !slices.Contains(steps, "VerityClose") {
		t.Fatalf("open: %v, steps = %v; want the rebuilt volume's close retried", err, steps)
	}
}

// A pod's volume is held whatever its stack looks like, so its pod or the
// reaper can close it.
func TestAdoptHoldsAStackItCannotMakeSenseOf(t *testing.T) {
	t.Parallel()
	crypt := mapperName(cryptKind, testPodUID, "weights")
	verity := mapperName(verityKind, testPodUID, "weights")
	tests := []struct {
		name    string
		request func(*testing.T) Request
		arrange func(ops *fakeOps)
	}{
		{
			name:    "the kernel does not say what the mapping sits on",
			request: testMutableRequest,
			arrange: func(ops *fakeOps) {
				ops.kernelErr = errors.New("sysfs is unreadable")
			},
		},
		{
			name:    "a verity layer over a writable crypt mapping",
			request: testRequest,
			arrange: func(ops *fakeOps) {
				ops.cryptRO[crypt] = false
			},
		},
		{
			name:    "a read-only crypt mapping left without its verity layer",
			request: testRequest,
			arrange: func(ops *fakeOps) {
				clear(ops.mounted)
				clear(ops.mountSource)
				ops.failOn = "CryptClose"
			},
		},
		{
			name:    "a mapping that sits on another mapping",
			request: testUnencryptedRequest,
			arrange: func(ops *fakeOps) {
				ops.verityLower[verity] = "/dev/mapper/another"
			},
		},
		{
			name:    "a verity layer that is not on the volume's crypt mapping",
			request: testRequest,
			arrange: func(ops *fakeOps) {
				ops.verityLower[verity] = "/dev/vdq"
				ops.failOn = "CryptClose"
			},
		},
		{
			name:    "a mount path that cannot be looked at",
			request: testRequest,
			arrange: func(ops *fakeOps) {
				ops.mountedErr = errors.New("the target cannot be read")
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newOps()
			restarted := openAndLoseTheRecord(t, ops, testOpener(t, ops), tc.request(t))
			tc.arrange(ops)

			got := mustAdopt(t, restarted, podIsThere)
			if got.Adopted != 1 || len(got.Stuck) != 0 || restarted.heldCount() != 1 {
				t.Fatalf("adopted %d, stuck %v, holding %d; want the volume held", got.Adopted, got.Stuck, restarted.heldCount())
			}
		})
	}
}

// A stray mapping named for a recorded volume is one more layer of that volume.
// The record was not written for those layers, so its commitment is withheld
// and the pod's repeated open is refused.
func TestAdoptTakesAStrayMappingOfAVolumesNameIntoTheVolumeWithoutItsCommitment(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	first.Records = newRecords()
	req := testUnencryptedRequest(t)
	if err := first.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	stray := mapperName(cryptKind, testPodUID, req.Name)
	ops.cryptOpen[stray] = true
	ops.cryptLower[stray] = "/dev/vdz"
	ops.failOn = "CryptClose"

	restarted := restart(first, ops)
	got := mustAdopt(t, restarted, podIsThere)
	if got.Adopted != 1 || len(got.Stuck) != 0 {
		t.Fatalf("adopted %d, stuck %v; want the stray held with the recorded volume", got.Adopted, got.Stuck)
	}
	if err := restarted.Open(t.Context(), req); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("the recorded volume's repeated open: got %v, want ErrNotAuthorized", err)
	}
}

// One volume's cgroup path serves for all of its pod's, so a volume rebuilt
// without the path does not leave the pod to be searched for.
func TestPodsGivesTheCgroupPathAnyOfAPodsVolumesHas(t *testing.T) {
	t.Parallel()
	root, _ := conflictTree(t)
	ops := newOps()
	first := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}
	restarted := openAndLoseTheRecord(t, ops, first, testRequest(t))
	mustAdopt(t, restarted, livenessFor{live: map[string]bool{}})
	later := testMutableRequest(t)
	later.Name = "datasets"
	later.Blob.Name = "datasets"
	later.Device = "/dev/disk/by-id/virtio-c8s-vol-datasets"
	if err := restarted.Open(t.Context(), later); err != nil {
		t.Fatalf("the pod's later open: %v", err)
	}

	if pods := restarted.Pods(); len(pods) != 1 || pods[0] != testPod(testPodUID) {
		t.Fatalf("pods = %+v, want the pod once, with the cgroup path its later open brought", pods)
	}
}

// The sidecar's close and the reaper's collection of the same volume arrive
// together. Only one may run the teardown: the second would remove a mapping
// name the kernel no longer has, or one a later open has republished.
func TestConcurrentClosesTearDownOnce(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	o.Records = newRecords()
	req := testRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}

	var closers sync.WaitGroup
	for range 4 {
		closers.Add(1)
		go func() {
			defer closers.Done()
			o.closeVolume(context.Background(), req.Pod.UID, req.Name)
		}()
	}
	closers.Wait()

	if n := strings.Count(ops.sequence(), "CryptClose"); n != 1 {
		t.Fatalf("the mapping was closed %d times, want once", n)
	}
	if o.heldCount() != 0 {
		t.Fatalf("opener holds %d mounts after the closes", o.heldCount())
	}
}

// The same, in the order that is hardest on the second closer: it arrives
// while the first is mid-teardown, and finds no volume to close or count.
func TestACloseDuringATeardownClosesNothing(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}

	closeAgainDuringTheTeardown := func() {
		ops.afterCryptClose = nil
		o.closeVolume(t.Context(), req.Pod.UID, req.Name)
		if n := o.ClosePod(t.Context(), req.Pod.UID); n != 0 {
			t.Errorf("a close during the teardown closed %d volumes, want 0", n)
		}
		if o.heldCount() != 0 || len(o.Pods()) != 0 {
			t.Errorf("a volume being closed is counted as held: %d mounts, pods %v", o.heldCount(), o.Pods())
		}
	}
	ops.afterCryptClose = closeAgainDuringTheTeardown
	o.closeVolume(t.Context(), req.Pod.UID, req.Name)

	if got := ops.sequence(); got != "CryptOpen,VerityOpen,MountRO,Unmount,VerityClose,CryptClose" {
		t.Fatalf("steps = %q, want one teardown", got)
	}
}

// Opener.mounts holds a volume from the start of its open to the end of its
// close, so once nothing is in flight it holds the held volumes and no others.
func TestMountsHoldsOnlyHeldVolumesOnceNothingIsInFlight(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		run  func(t *testing.T, ops *fakeOps, o *Opener)
	}{
		{
			name: "an open that fails a step",
			run: func(t *testing.T, ops *fakeOps, o *Opener) {
				ops.failOn = "VerityOpen"
				_ = o.Open(t.Context(), testRequest(t))
			},
		},
		{
			name: "an open whose caller is cancelled",
			run: func(t *testing.T, ops *fakeOps, o *Opener) {
				ctx, cancel := context.WithCancel(t.Context())
				ops.afterCryptOpen = cancel
				_ = o.Open(ctx, testRequest(t))
			},
		},
		{
			name: "an open that cannot be recorded",
			run: func(t *testing.T, _ *fakeOps, o *Opener) {
				o.Records.(*fakeRecords).putErr = errors.New("state directory is read-only")
				_ = o.Open(t.Context(), testRequest(t))
			},
		},
		{
			name: "the later of two opens in flight of one volume",
			run: func(t *testing.T, ops *fakeOps, o *Opener) {
				ops.afterCryptOpen = func() {
					ops.afterCryptOpen = nil
					_ = o.Open(t.Context(), testRequest(t))
				}
				_ = o.Open(t.Context(), testRequest(t))
			},
		},
		{
			name: "a volume opened and closed",
			run: func(t *testing.T, _ *fakeOps, o *Opener) {
				_ = o.Open(t.Context(), testRequest(t))
				o.closeVolume(t.Context(), testPodUID, "weights")
			},
		},
		{
			name: "a volume reopened under its close",
			run: func(t *testing.T, ops *fakeOps, o *Opener) {
				_ = o.Open(t.Context(), testRequest(t))
				ops.afterCryptClose = func() {
					ops.afterCryptClose = nil
					_ = o.Open(t.Context(), testRequest(t))
				}
				o.closeVolume(t.Context(), testPodUID, "weights")
			},
		},
		{
			name: "a mapping that refuses to close",
			run: func(t *testing.T, ops *fakeOps, o *Opener) {
				_ = o.Open(t.Context(), testRequest(t))
				ops.failOn = "CryptClose"
				o.closeVolume(t.Context(), testPodUID, "weights")
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newOps()
			o := testOpener(t, ops)
			o.Records = newRecords()

			tc.run(t, ops, o)

			if len(o.mounts) != o.heldCount() {
				t.Fatalf("mounts holds %d volumes, of which %d are held", len(o.mounts), o.heldCount())
			}
		})
	}
}

// A pod has one mount of a volume at a time. Of two opens of one pod's volume
// in flight together, the later is refused before any privileged step and
// leaves the earlier one's intact.
func TestTheLaterOfTwoOpensInFlightOfOneVolumeLeavesTheEarlierIntact(t *testing.T) {
	t.Parallel()
	ops := newOps()
	recs := newRecords()
	o := testOpener(t, ops)
	o.Records = recs
	req := testRequest(t)

	var later error
	openAgainWhileInFlight := func() {
		ops.afterCryptOpen = nil
		later = o.Open(t.Context(), req)
	}
	ops.afterCryptOpen = openAgainWhileInFlight
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("earlier open: %v", err)
	}
	if !errors.Is(later, ErrVolumeInUse) {
		t.Fatalf("later open: got %v, want ErrVolumeInUse", later)
	}
	if n := strings.Count(ops.sequence(), "CryptOpen"); n != 1 {
		t.Fatalf("crypt opens = %d, want only the earlier open's", n)
	}
	if c, v, m := ops.leaked(); c != 1 || v != 1 || m != 1 {
		t.Fatalf("the earlier volume is crypt=%d verity=%d mounts=%d, want all held", c, v, m)
	}
	if o.heldCount() != 1 {
		t.Fatalf("opener holds %d mounts, want the earlier open's", o.heldCount())
	}
	if left := recs.all(); len(left) != 1 {
		t.Fatalf("records = %+v, want the one for the earlier open", left)
	}
}

func TestOpenRejectsAnotherVolumeBlob(t *testing.T) {
	t.Parallel()
	for _, mutable := range []bool{false, true} {
		for _, alreadyOpen := range []bool{false, true} {
			t.Run(fmt.Sprintf("mutable=%t/open=%t", mutable, alreadyOpen), func(t *testing.T) {
				ops := newOps()
				o := testOpener(t, ops)
				req := testRequest(t)
				if mutable {
					req = testMutableRequest(t)
				}
				if alreadyOpen {
					if err := o.Open(t.Context(), req); err != nil {
						t.Fatal(err)
					}
				}
				before := ops.sequence()
				req.Blob.Name = "other"
				if err := o.Open(t.Context(), req); !errors.Is(err, ErrNotAuthorized) {
					t.Fatalf("got %v, want ErrNotAuthorized", err)
				}
				if got := ops.sequence(); got != before {
					t.Fatalf("device operations changed from %q to %q", before, got)
				}
			})
		}
	}
}

func testUnencryptedRequest(t *testing.T) Request {
	t.Helper()
	req := testRequest(t)
	blob, err := volume.NewUnencryptedBlob("weights", *req.Blob.Verity)
	if err != nil {
		t.Fatalf("blob: %v", err)
	}
	req.Blob = blob
	return req
}

func TestOpenUnencryptedStacksVerityOnTheDevice(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	req := testUnencryptedRequest(t)
	if err := o.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	if got := ops.sequence(); got != "VerityOpen,MountRO" {
		t.Fatalf("sequence = %q", got)
	}
	if lower := ops.verityLower["c8s-verity-"+testPodUID+"-weights"]; lower != req.Device {
		t.Errorf("verity stacked on %q, want the volume's device", lower)
	}
	if m := ops.mounts[0]; m.fsType != fsTypeErofs || !m.readOnly || !strings.HasSuffix(m.source, "c8s-verity-"+testPodUID+"-weights") {
		t.Errorf("mount = %+v, want the verity device read-only", m)
	}

	o.closeVolume(t.Context(), testPodUID, "weights")
	if got := ops.sequence(); got != "VerityOpen,MountRO,Unmount,VerityClose" {
		t.Errorf("sequence = %q", got)
	}
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Errorf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
}

func TestOpenUnencryptedUnwindsEveryCompletedStepOnFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ failOn, wantSeq string }{
		{"VerityOpen", "VerityOpen"},
		{"MountRO", "VerityOpen,MountRO,VerityClose"},
	} {
		ops := newOps()
		ops.failOn = tc.failOn
		o := testOpener(t, ops)
		if err := o.Open(t.Context(), testUnencryptedRequest(t)); err == nil {
			t.Fatalf("%s: open succeeded despite failure", tc.failOn)
		}
		if got := ops.sequence(); got != tc.wantSeq {
			t.Errorf("%s: sequence = %q, want %q", tc.failOn, got, tc.wantSeq)
		}
		if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
			t.Errorf("%s: leaked crypt=%d verity=%d mounts=%d", tc.failOn, c, v, m)
		}
	}
}

// The verity mapping holds an unencrypted volume's device, so it is what a
// close must confirm gone before the record goes.
func TestCloseKeepsAnUnencryptedVolumeWhoseVerityRefusesToClose(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	o.Records = newRecords()
	if err := o.Open(t.Context(), testUnencryptedRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}
	ops.failOn = "VerityClose"
	o.closeVolume(t.Context(), testPodUID, "weights")
	if o.heldCount() != 1 || len(o.Records.(*fakeRecords).all()) != 1 {
		t.Fatal("a volume whose verity mapping is still open was forgotten")
	}
}

// An encrypted and an unencrypted blob of one root hash are different volumes:
// a pod holding one is not handed the other.
func TestOpenRefusesAnEncryptionFlipOnAnOpenVolume(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		first, second func(*testing.T) Request
	}{
		{"encrypted then unencrypted", testRequest, testUnencryptedRequest},
		{"unencrypted then encrypted", testUnencryptedRequest, testRequest},
	} {
		o := testOpener(t, newOps())
		if err := o.Open(t.Context(), tc.first(t)); err != nil {
			t.Fatalf("%s: first open: %v", tc.name, err)
		}
		if err := o.Open(t.Context(), tc.second(t)); !errors.Is(err, ErrNotAuthorized) {
			t.Errorf("%s: got %v, want ErrNotAuthorized", tc.name, err)
		}
	}
}

func TestUnencryptedOpensShareADevice(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	o := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}}
	first := testUnencryptedRequest(t)
	second := testUnencryptedRequest(t)
	second.Pod = testPod(otherUID)
	if err := o.Open(t.Context(), first); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if err := o.Open(t.Context(), second); err != nil {
		t.Fatalf("second reader of the device: %v", err)
	}
	if len(ops.verityOpen) != 2 {
		t.Errorf("%d verity mappings, want one per pod", len(ops.verityOpen))
	}
}

// A restarted volumed keeps an unencrypted volume whose pod is still there,
// and closes it once the pod goes.
func TestAdoptKeepsAnUnencryptedVolumeWhosePodIsStillThere(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o := testOpener(t, ops)
	o.Records = newRecords()
	if err := o.Open(t.Context(), testUnencryptedRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}

	next := restart(o, ops)
	got := mustAdopt(t, next, livenessFor{live: map[string]bool{testPodUID: true}})
	if got.Adopted != 1 || got.Closed != 0 || len(got.Stuck) != 0 {
		t.Fatalf("reconciliation = %+v, want the volume adopted", got)
	}
	if _, v, m := ops.leaked(); v != 1 || m != 1 {
		t.Fatalf("a live pod's volume was torn down: verity=%d mounts=%d", v, m)
	}
	next.closeVolume(t.Context(), testPodUID, "weights")
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Errorf("leaked crypt=%d verity=%d mounts=%d", c, v, m)
	}
}

func TestVolumeOfReadsBackWhatMapperNameWrote(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{cryptKind, verityKind} {
		podUID, name, ok := volumeOf(mapperName(kind, testPodUID, "weights-v2"))
		if !ok || podUID != testPodUID || name != "weights-v2" {
			t.Errorf("volumeOf of a %s mapping = %q, %q, %v; want its pod and volume", kind, podUID, name, ok)
		}
	}
	for _, mapper := range []string{
		"c8s-crypt-podA-weights",
		"c8s-crypt-" + strings.Repeat("x", 36) + "-weights",
		"c8s-crypt-" + testPodUID,
		"c8s-crypt-" + testPodUID + "-",
		"c8s-crypt-" + testPodUID + "_weights",
		"c8s-crypt-" + testPodUID + "-Weights",
		"c8s-snapshot-" + testPodUID + "-weights",
		"luks-" + testPodUID + "-weights",
	} {
		if _, _, ok := volumeOf(mapper); ok {
			t.Errorf("%q was read as a pod's volume", mapper)
		}
	}
}

// openerWithAStaleRecord has a record of a volume that no open of it wrote.
func openerWithAStaleRecord(t *testing.T, ops *fakeOps) (*Opener, *fakeRecords) {
	t.Helper()
	o := testOpener(t, ops)
	recs := newRecords()
	o.Records = recs
	if err := recs.Put(testRecord()); err != nil {
		t.Fatal(err)
	}
	return o, recs
}

// A record of a volume the pod has no mount of is stale, so an open removes it
// before it maps anything its commitment could be read against.
func TestAnOpenRemovesAStaleRecordBeforeItBuilds(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o, recs := openerWithAStaleRecord(t, ops)
	staleAtFirstStep := true
	ops.afterCryptOpen = func() {
		staleAtFirstStep = len(recs.all()) != 0
	}

	if err := o.Open(t.Context(), testRequest(t)); err != nil {
		t.Fatalf("open: %v", err)
	}
	if staleAtFirstStep {
		t.Fatal("the stale record was there when the open mapped the device, want it removed first")
	}
}

func TestAnOpenThatCannotRemoveAStaleRecordBuildsNothing(t *testing.T) {
	t.Parallel()
	ops := newOps()
	o, recs := openerWithAStaleRecord(t, ops)
	recs.removeErr = errors.New("the state directory is unwritable")

	if err := o.Open(t.Context(), testRequest(t)); !errors.Is(err, recs.removeErr) {
		t.Fatalf("open: got %v, want the remove's error", err)
	}
	if steps := ops.sequence(); steps != "" || o.heldCount() != 0 {
		t.Fatalf("the open ran %q and holds %d volumes, want nothing built", steps, o.heldCount())
	}
}
