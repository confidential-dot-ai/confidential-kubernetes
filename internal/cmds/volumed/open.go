package volumed

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/volume"
)

// cleanupTimeout bounds an unwind that no longer has a caller waiting on it.
const cleanupTimeout = 30 * time.Second

// cleanupContext detaches the unwind from the caller's cancellation.
//
// INVARIANT: every device-mapper target this daemon creates is either owned by
// a live mount or removed. A fetcher whose request deadline expires mid-open
// cancels ctx, and closing a mapping needs a live context to run cryptsetup —
// so unwinding on the caller's ctx cannot remove what the open already created,
// and the leaked mapper name fails every retry with "already exists".
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// DeviceOps are the privileged steps. Behind an interface so the orchestration
// and every unwind path are exercised without device-mapper.
//
// Each Open has a matching Close, and the orchestration calls Close for every
// step it completed when a later one fails.
type DeviceOps interface {
	CryptOpen(ctx context.Context, device, mapper string, key []byte, readOnly bool) error
	CryptClose(ctx context.Context, mapper string) error
	VerityOpen(ctx context.Context, dataDev, mapper string, v volume.Verity) error
	VerityClose(ctx context.Context, mapper string) error
	// MountRO and MountRW take the resolved target as an open handle rather
	// than a path: the implementation mounts through /proc/self/fd so nothing
	// can be swapped between resolving the target and using it. Unmount takes
	// a path, because by teardown that handle is long closed.
	MountRO(ctx context.Context, source string, target *os.File, fsType string) error
	MountRW(ctx context.Context, source string, target *os.File, fsType string) error
	Unmount(ctx context.Context, target string) error
	// Mappings names every device-mapper target the kernel has.
	Mappings(ctx context.Context) ([]string, error)
	// MappingOf returns what the kernel says of the target with this name, and
	// false when the kernel has no such target. An error means the kernel
	// could not be asked or the target's details could not be read.
	MappingOf(ctx context.Context, mapper string) (Mapping, bool, error)
	// MountedDevice returns the device number of the filesystem at target, and
	// false when nothing is mounted there.
	MountedDevice(ctx context.Context, target string) (uint64, bool, error)
}

// Mapping is what the kernel says of one device-mapper target.
type Mapping struct {
	// Dev is the target's device number.
	Dev uint64
	// Lower is the one device the target sits on: a disk as SerialDevices
	// spells one, a mapping by its node under /dev/mapper.
	Lower    string
	ReadOnly bool
}

// ErrNotAuthorized is returned when a caller presents the wrong key for a
// volume already open under its pod.
var ErrNotAuthorized = errors.New("volumed: not authorized for this volume")

// ErrTooManyMounts reports the per-node cap. Each mount costs two device-mapper
// devices and a mount, and every cw pod can reach the socket.
var ErrTooManyMounts = errors.New("volumed: too many open volumes on this node")

// ErrVolumeInUse reports an open that conflicts with a live mount of the same
// device. Two read-write mounts of one device corrupt the filesystem, and a
// read-write mount under read-only readers corrupts what they read, so a
// device shared with any mount refuses a mutable open, and one shared with a
// mutable mount refuses every open. An open of a volume its own pod is still
// opening or closing is refused the same way.
var ErrVolumeInUse = errors.New("volumed: volume device is already in use")

// errClosedWhileOpening reports an open whose pod closed the volume before the
// open could publish it.
var errClosedWhileOpening = errors.New("volumed: the volume was closed while it was opening")

// Request is one open, after the caller has been resolved.
type Request struct {
	// Pod is the calling pod, as the kernel placed it. Its cgroup path is held
	// so teardown can ask whether the pod still exists.
	Pod    PodCgroup
	Name   string
	Device string
	Blob   volume.Blob
}

// mountStage is where a volume is between the start of its open and the end of
// its close. Opener.mounts holds it for that time: it leaves when its teardown
// succeeds, or when its open does not land and leaves no mapping behind.
//
//	opening -> published -> closing
//	opening or closing -> stuck -> closing, each time a teardown fails
type mountStage uint8

const (
	mountOpening mountStage = iota
	mountPublished
	mountClosing
	// Its teardown failed. The next close or open of the volume retries it.
	mountStuck
)

// mount is a volume from the start of its open to the end of its close. The
// commitment is what a second caller must reproduce to be handed the same
// mapping; a mount adopted without a record of its layers has the zero one,
// which no caller reproduces. The device and mode are kept so an open that would
// mount the same device unsafely is refused (see ErrVolumeInUse).
type mount struct {
	pod         PodCgroup
	name        string
	commitment  [sha256.Size]byte
	device      string
	mutable     bool
	unencrypted bool

	// built counts the layers, the device's first, that teardown closes: the
	// ones the open built, or the whole stack when the mount may hold more, as an
	// adopted mount does and a failed open that left its base mapping behind. It
	// is final before the mount is held.
	built int

	// shared is the node's stack the mount uses, in place of a stack of its own.
	// It is set, with a reference taken, once the open has acquired it.
	shared *sharedStack

	// Opener.mu guards the writes of stage and target.
	stage mountStage
	// target is empty until the open has mounted the volume.
	target string
}

// layers is the volume's device stack, the device's first: the crypt mapping
// unless the volume is unencrypted, then the verity mapping unless it is
// mutable.
//
// INVARIANT: there is at least one. No blob describes, and no set of listed
// mappings makes, a volume that is both unencrypted and mutable.
func (m *mount) layers() []layer {
	if m.shared != nil {
		return m.shared.layers()
	}
	var stack []layer
	if !m.unencrypted {
		stack = append(stack, cryptMapping{name: mapperName(cryptKind, m.pod.UID, m.name)})
	}
	if !m.mutable {
		stack = append(stack, verityMapping{name: mapperName(verityKind, m.pod.UID, m.name)})
	}
	return stack
}

// builtLayers are the layers teardown closes, as built counts them.
func (m *mount) builtLayers() []layer {
	return m.layers()[:m.built]
}

// base is the mapping holding the volume's device.
func (m *mount) base() string {
	return m.layers()[0].mapper()
}

// topLayer is the layer the volume's filesystem is on.
func (m *mount) topLayer() layer {
	stack := m.layers()
	return stack[len(stack)-1]
}

// held reports whether the pod has the volume, which no close is tearing down.
func (m *mount) held() bool { return m.stage == mountPublished || m.stage == mountStuck }

// opening is one Open in flight. A close of its pod asks it to stop and waits
// for it to end.
type opening struct {
	podUID string
	// Opener.mu guards stop.
	stop bool
	// ended is closed when the Open has returned.
	ended chan struct{}
}

// Opener opens volumes and remembers what it has open.
type Opener struct {
	Ops DeviceOps
	// Targets resolves the volume mount within kubelet's pod directory.
	Targets KubeletTargets
	// MaxMounts caps the volumes at any stage, opens in flight included; zero
	// means DefaultMaxMounts.
	MaxMounts int
	// Records keeps each open volume's commitment across this daemon's own
	// restart; nil keeps none, and every repeated open is then refused after one.
	Records MountRecords
	// Share opens each immutable volume once on the node for every pod that
	// presents the same commitment, instead of once per pod (see sharedStack).
	Share bool
	// SharedLinger keeps a shared unencrypted volume open this long after its
	// last pod closes it, mounted under HolderDir. An encrypted one closes with
	// its last pod.
	SharedLinger time.Duration
	HolderDir    string
	// Now is the clock the linger is measured on; nil uses time.Now.
	Now func() time.Time

	mu sync.Mutex
	// INVARIANT: a pod has at most one mount of a volume, at any stage.
	mounts []*mount
	opens  []*opening
	// shared holds the shared stacks by their verity mapping's name.
	shared map[string]*sharedStack
}

// DefaultMaxMounts bounds live volumes when MaxMounts is unset.
const DefaultMaxMounts = 64

// Open makes the volume available at the calling pod's mount target, and is
// idempotent for a caller repeating an identical request — which a restarted
// sidecar does, since kubelet restarts it for the pod's life.
//
// A request naming a volume already open must present the same key, mode, and
// root hash. Without that check the volume *name* would be the credential, and
// a name is a label in a host-written annotation: any pod reaching the socket
// would be handed the plaintext once one entitled pod had opened it.
func (o *Opener) Open(ctx context.Context, req Request) error {
	if err := req.Blob.Validate(); err != nil {
		return err
	}
	var key []byte
	if !req.Blob.Unencrypted {
		var err error
		if key, err = req.Blob.DecodeKey(); err != nil {
			return err
		}
		defer zero(key)
	}
	if err := volume.ValidVolumeName(req.Name); err != nil {
		return err
	}
	if req.Blob.Name != req.Name {
		return ErrNotAuthorized
	}

	commitment := commitmentFor(key, req.Blob)

	attempt := o.begin(req.Pod.UID)
	defer o.end(attempt)

	if err := o.retryStuck(ctx, req.Pod.UID, req.Name); err != nil {
		return err
	}
	o.mu.Lock()
	if attempt.stop {
		o.mu.Unlock()
		return errClosedWhileOpening
	}
	if existing := o.mountOf(req.Pod.UID, req.Name); existing != nil {
		answer := answerFor(existing, commitment)
		o.mu.Unlock()
		return answer
	}
	if len(o.mounts) >= o.maxMounts() {
		o.mu.Unlock()
		return ErrTooManyMounts
	}
	if o.deviceConflict(req.Device, req.Blob.Mutable) {
		o.mu.Unlock()
		return ErrVolumeInUse
	}
	// The opening mount claims the device for the open's duration, so a
	// conflicting open racing this one is judged against it.
	m := &mount{
		stage:       mountOpening,
		pod:         req.Pod,
		name:        req.Name,
		commitment:  commitment,
		device:      req.Device,
		mutable:     req.Blob.Mutable,
		unencrypted: req.Blob.Unencrypted,
	}
	o.mounts = append(o.mounts, m)
	o.mu.Unlock()
	defer o.removeIfStillOpening(m)

	// With no mount of the volume, a record of it is stale.
	if err := o.removeRecord(req.Pod.UID, req.Name); err != nil {
		return err
	}
	if err := o.open(ctx, m, req.Blob, key); err != nil {
		o.closeWhatIsLeft(ctx, m)
		return err
	}

	// A cancelled caller is one that has already posted its close (the sidecar
	// cancels the open before it does), so a mapping landing now would outlive
	// its pod with only the reaper behind it.
	if err := ctx.Err(); err != nil {
		o.finishClose(ctx, m)
		return err
	}
	if err := o.publish(m, attempt); err != nil {
		o.finishClose(ctx, m)
		return err
	}
	return nil
}

// begin registers an Open in flight for the pod.
func (o *Opener) begin(podUID string) *opening {
	attempt := &opening{
		podUID: podUID,
		ended:  make(chan struct{}),
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.opens = append(o.opens, attempt)
	return attempt
}

// end forgets an Open that is returning, and lets a close that waits for it go
// on.
func (o *Opener) end(attempt *opening) {
	o.mu.Lock()
	o.opens = slices.DeleteFunc(o.opens, func(other *opening) bool {
		return other == attempt
	})
	o.mu.Unlock()
	close(attempt.ended)
}

// retryStuck runs the teardown a stuck mount of the pod's volume is waiting
// for, whatever key the caller presents: any process in the pod may already
// close its volumes. A stuck mount is not answered as open, because its
// teardown detached the mount point before the mapping refused to close.
func (o *Opener) retryStuck(ctx context.Context, podUID, name string) error {
	o.mu.Lock()
	m := o.takeStuckVolume(podUID, name)
	o.mu.Unlock()
	if m == nil {
		return nil
	}
	if !o.finishClose(ctx, m) {
		return fmt.Errorf("volumed: an earlier mapping of volume %s has not closed", name)
	}
	return nil
}

// answerFor is what an open is told when its pod already has a mount of the
// volume: a published one is the same open repeated, if the caller reproduces
// its commitment, and one at any other stage is not ready to be judged.
func answerFor(existing *mount, commitment [sha256.Size]byte) error {
	if existing.stage != mountPublished {
		return ErrVolumeInUse
	}
	if subtle.ConstantTimeCompare(existing.commitment[:], commitment[:]) != 1 {
		return ErrNotAuthorized
	}
	return nil
}

// closeWhatIsLeft closes the layers a failed open built. The pod has no other
// mount of the volume, so a base mapping the kernel still has after that is
// this open's, and its whole stack is torn down.
func (o *Opener) closeWhatIsLeft(ctx context.Context, m *mount) {
	if o.teardown(ctx, m) {
		return
	}
	m.built = len(m.layers())
	o.finishClose(ctx, m)
}

// publish takes ownership of a completed mount. Recording and publishing
// happen under one lock, so a close cannot land between them.
//
// A mount whose open was asked to stop by its pod's close is not published.
// A mount that cannot be recorded is not published either: the next volumed
// would find it without its commitment, and could not answer its pod's
// repeated open.
func (o *Opener) publish(m *mount, attempt *opening) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if attempt.stop {
		return errClosedWhileOpening
	}
	if o.Records != nil {
		if err := o.Records.Put(recordFor(m)); err != nil {
			return err
		}
	}
	m.stage = mountPublished
	return nil
}

// A mount still opening when its open returns was not published.
func (o *Opener) removeIfStillOpening(m *mount) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if m.stage == mountOpening {
		o.removeMount(m)
	}
}

// Caller holds mu.
func (o *Opener) removeMount(m *mount) {
	o.mounts = slices.DeleteFunc(o.mounts, func(other *mount) bool { return other == m })
}

// mountOf returns the pod's mount of the named volume at any stage, or nil.
// Caller holds mu.
func (o *Opener) mountOf(podUID, name string) *mount {
	for _, m := range o.mounts {
		if m.pod.UID == podUID && m.name == name {
			return m
		}
	}
	return nil
}

// heldMount returns the mount the pod holds of the named volume, or nil.
// Caller holds mu.
func (o *Opener) heldMount(podUID, name string) *mount {
	m := o.mountOf(podUID, name)
	if m == nil || !m.held() {
		return nil
	}
	return m
}

// deviceConflict reports whether opening device in mode mutable conflicts with
// a mount at any stage: in flight, held or being closed. Caller holds mu.
func (o *Opener) deviceConflict(device string, mutable bool) bool {
	for _, m := range o.mounts {
		if m.device == device && (m.mutable || mutable) {
			return true
		}
	}
	return false
}

// open builds the volume's layers, the device's first, and mounts the top one.
// It counts on m each layer that lands and sets m's target once the volume is
// mounted, so a failed open's teardown closes exactly what it built.
func (o *Opener) open(ctx context.Context, m *mount, b volume.Blob, key []byte) error {
	target, err := o.Targets.Dir(m.pod.UID, KubeVolumeName(m.name))
	if err != nil {
		return err
	}
	defer target.Close()

	if o.Share && !m.mutable {
		return o.openShared(ctx, m, b, key, target)
	}
	lower := m.device
	for _, l := range m.layers() {
		if err := l.open(ctx, o.Ops, lower, b, key); err != nil {
			return err
		}
		m.built++
		lower = devPath(l.mapper())
	}
	if err := m.topLayer().mountVolume(ctx, o.Ops, target); err != nil {
		return fmt.Errorf("volumed: mount: %w", err)
	}
	o.mu.Lock()
	m.target = target.Name()
	o.mu.Unlock()
	return nil
}

// ClosePod tears down every volume a pod holds — the sidecar's termination
// close, and the reaper's collection of a dead pod — and reports how many it
// closed. It asks the pod's opens in flight to stop, which they do by tearing
// down what they built, and does not count those.
//
// INVARIANT: it returns once none of the pod's opens is in flight, so nothing
// of the pod is mounted afterwards, unless the caller stops waiting first.
func (o *Opener) ClosePod(ctx context.Context, podUID string) int {
	if podUID == "" {
		return 0
	}
	doomed, stopped := o.takePod(podUID)
	closed := 0
	for _, m := range doomed {
		if o.finishClose(ctx, m) {
			closed++
		}
	}
	for _, attempt := range stopped {
		select {
		case <-attempt.ended:
		case <-ctx.Done():
		}
	}
	return closed
}

// takePod takes the volumes the pod holds, for the caller to tear down, and
// asks the pod's opens in flight to stop.
func (o *Opener) takePod(podUID string) ([]*mount, []*opening) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var doomed []*mount
	for _, m := range o.mounts {
		if m.held() && m.pod.UID == podUID {
			m.stage = mountClosing
			doomed = append(doomed, m)
		}
	}
	var stopped []*opening
	for _, attempt := range o.opens {
		if attempt.podUID == podUID {
			attempt.stop = true
			stopped = append(stopped, attempt)
		}
	}
	return doomed, stopped
}

// takeHeldVolume marks the mount the pod holds of the volume as closing and
// returns it, or returns nil when the pod does not hold the volume. Taking and
// marking it is one critical section, so two closers of one volume cannot both
// run its teardown. Caller holds mu.
func (o *Opener) takeHeldVolume(podUID, name string) *mount {
	m := o.heldMount(podUID, name)
	if m != nil {
		m.stage = mountClosing
	}
	return m
}

// takeStuckVolume is takeHeldVolume for a mount whose teardown failed: it
// returns nil when the pod's mount of the volume is at any other stage. Caller
// holds mu.
func (o *Opener) takeStuckVolume(podUID, name string) *mount {
	m := o.mountOf(podUID, name)
	if m == nil || m.stage != mountStuck {
		return nil
	}
	return o.takeHeldVolume(podUID, name)
}

// finishClose tears down a mount no pod is to keep, one being closed or one
// whose open did not land, and reports success. A mapping that refuses to
// close stays as a stuck mount, with its record if it has one: it still holds
// the key and the device, so it must stay visible to deviceConflict and to the
// reaper, which retries it each sweep.
//
// INVARIANT: a mount this volumed published has a record.
func (o *Opener) finishClose(ctx context.Context, m *mount) bool {
	closed := o.teardown(ctx, m)
	o.mu.Lock()
	defer o.mu.Unlock()
	if !closed {
		m.stage = mountStuck
		return false
	}
	// A record that will not go is removed by the volume's next open.
	_ = o.removeRecord(m.pod.UID, m.name)
	o.removeMount(m)
	return true
}

// teardown unmounts the volume when it is mounted and closes the layers the
// mount has, top first. It does not stop at the first failure: the
// device-mapper targets hold the key, so a failed unmount must not leave them
// behind. It reports whether the base mapping — the layer holding the device,
// and the key when there is one — actually closed.
//
// INVARIANT: the kernel has the last word. A base mapping it no longer has is
// closed, whatever its close reported.
func (o *Opener) teardown(ctx context.Context, m *mount) bool {
	cleanup, cancel := cleanupContext(ctx)
	defer cancel()
	if m.target != "" {
		_ = o.Ops.Unmount(cleanup, m.target)
	}
	if m.shared != nil {
		o.releaseShared(cleanup, m.shared)
		return true
	}
	if m.built == 0 {
		return o.mappingGone(cleanup, m.base())
	}
	return o.closeLayers(cleanup, m.builtLayers()) || o.mappingGone(cleanup, m.base())
}

// closeLayers closes layers, of which there is at least one, top first and past
// any failure, and reports whether the base layer, the first, closed.
func (o *Opener) closeLayers(ctx context.Context, layers []layer) bool {
	for _, l := range slices.Backward(layers[1:]) {
		_ = l.close(ctx, o.Ops)
	}
	return layers[0].close(ctx, o.Ops) == nil
}

// mappingGone reports whether the kernel no longer has a mapping. One it
// cannot be asked about counts as still there.
func (o *Opener) mappingGone(ctx context.Context, mapper string) bool {
	_, found, err := o.Ops.MappingOf(ctx, mapper)
	return err == nil && !found
}

// Reconciliation is what Adopt did to this node's C8s mappings: the volumes it
// kept, the stray mappings it closed, and what refused to close.
type Reconciliation struct {
	Adopted int
	Closed  int
	Stuck   []string
	// WithoutCommitment names the base mappings of the volumes held open
	// without one.
	WithoutCommitment []string
}

// closeStray closes the C8s mappings among those named for no pod's volume.
func (o *Opener) closeStray(ctx context.Context, notVolumes []string) (int, []string) {
	var stray []layer
	// verity is stacked on crypt and holds it open, so it goes first.
	for _, name := range ofKind(notVolumes, verityKind) {
		stray = append(stray, verityMapping{name: name})
	}
	for _, name := range ofKind(notVolumes, cryptKind) {
		stray = append(stray, cryptMapping{name: name})
	}
	closed := 0
	var stuck []string
	for _, l := range stray {
		if err := l.close(ctx, o.Ops); err != nil {
			stuck = append(stuck, l.mapper())
			continue
		}
		closed++
	}
	return closed, stuck
}

// ofKind returns the C8s mappings of a kind.
func ofKind(mappings []string, kind string) []string {
	prefix := "c8s-" + kind + "-"
	var names []string
	for _, name := range mappings {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	return names
}

// podByUID is the pod with its cgroup, when the node shows one for it. Without
// it the reaper looks for the pod again at every sweep.
func podByUID(live PodLiveness, podUID string) PodCgroup {
	if pod, found, err := live.Find(podUID); err == nil && found {
		return pod
	}
	return PodCgroup{UID: podUID}
}

func (o *Opener) listRecords() ([]Record, error) {
	if o.Records == nil {
		return nil, nil
	}
	return o.Records.List()
}

// removeRecord removes the record of the pod's volume, if there is one.
func (o *Opener) removeRecord(podUID, volumeName string) error {
	if o.Records == nil {
		return nil
	}
	return o.Records.Remove(podUID, volumeName)
}

// Pods returns the distinct pods holding a volume, so teardown can ask which of
// them still exist.
func (o *Opener) Pods() []PodCgroup {
	o.mu.Lock()
	defer o.mu.Unlock()
	listed := map[string]int{}
	var out []PodCgroup
	for _, m := range o.mounts {
		if !m.held() {
			continue
		}
		i, dup := listed[m.pod.UID]
		if !dup {
			listed[m.pod.UID] = len(out)
			out = append(out, m.pod)
			continue
		}
		// A volume adopted while its pod's cgroup was not found lacks the path.
		if out[i].Path == "" {
			out[i] = m.pod
		}
	}
	return out
}

func (o *Opener) maxMounts() int {
	if o.MaxMounts > 0 {
		return o.MaxMounts
	}
	return DefaultMaxMounts
}

// commitmentFor binds a mapping to the exact key and mode that opened it — and,
// for an immutable volume, the root hash. Without the mode a caller holding the
// key could be handed a writable mapping by presenting an immutable request, or
// the reverse. An unencrypted volume has no key, so its root hash alone binds
// it: nothing it guards is secret from the host. The encrypted forms are what
// an earlier volumed recorded, so they stay as they were; the unencrypted tag
// cannot read as one of them, because a key is always KeyBytes long.
func commitmentFor(key []byte, b volume.Blob) [sha256.Size]byte {
	h := sha256.New()
	if b.Unencrypted {
		h.Write([]byte("unencrypted"))
	}
	h.Write(key)
	if b.Mutable {
		h.Write([]byte("mutable"))
	} else {
		h.Write([]byte(b.Verity.RootHash))
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// The kind of layer a mapper name carries, which Adopt matches on.
const (
	cryptKind  = "crypt"
	verityKind = "verity"
)

// mapperName is scoped by pod so two pods opening the same volume get their own
// mappings, and one pod's teardown cannot remove another's.
func mapperName(kind, podUID, name string) string {
	return fmt.Sprintf("c8s-%s-%s-%s", kind, podUID, name)
}

// volumeOf is the inverse of mapperName: it returns the pod and the volume a
// C8s mapping was named for.
func volumeOf(mapper string) (string, string, bool) {
	const uidLen = 36
	for _, kind := range []string{cryptKind, verityKind} {
		rest, found := strings.CutPrefix(mapper, "c8s-"+kind+"-")
		if !found || len(rest) <= uidLen || rest[uidLen] != '-' {
			continue
		}
		podUID, name := rest[:uidLen], rest[uidLen+1:]
		if podUIDRE.MatchString(podUID) && ValidVolumeName(name) == nil {
			return podUID, name, true
		}
	}
	return "", "", false
}

// mapperDir is where device-mapper publishes its nodes. A mapper name is a bare
// name beneath it, never a path.
const mapperDir = "/dev/mapper"

func devPath(mapper string) string { return mapperDir + "/" + mapper }

// zero best-effort clears a key buffer. The blob arrived as JSON, so copies
// exist that cannot be reached; this clears the one that was used.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
