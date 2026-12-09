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
	// ListMappings names the device-mapper targets published on this node.
	ListMappings(ctx context.Context) ([]string, error)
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
// mutable mount refuses every open.
var ErrVolumeInUse = errors.New("volumed: volume device is already in use")

// Request is one open, after the caller has been resolved.
type Request struct {
	// Pod is the calling pod, as the kernel placed it. Its cgroup path is held
	// so teardown can ask whether the pod still exists.
	Pod    PodCgroup
	Name   string
	Device string
	Blob   volume.Blob
}

// mount is a live volume. The commitment is what a second caller must reproduce
// to be handed the same mapping. The device and mode are kept so an open that
// would mount the same device unsafely is refused (see ErrVolumeInUse).
type mount struct {
	pod         PodCgroup
	name        string
	commitment  [sha256.Size]byte
	device      string
	mutable     bool
	unencrypted bool
	target      string
}

// base is the mapping holding the volume's device.
func (m *mount) base() string { return baseMapper(m.unencrypted, m.pod.UID, m.name) }

// Opener opens volumes and remembers what it has open.
type Opener struct {
	Ops DeviceOps
	// Targets resolves the volume mount within kubelet's pod directory.
	Targets Targets
	// MaxMounts caps live volumes; zero means DefaultMaxMounts.
	MaxMounts int
	// Records persists what is open across this daemon's own restart; nil
	// keeps no records, and nothing then survives a restart.
	Records MountRecords

	mu     sync.Mutex
	mounts map[string]*mount
	// opening holds every open in flight, so a concurrent open is judged
	// against one that has not landed in mounts yet.
	opening map[*inFlightOpen]struct{}
}

// inFlightOpen is the device an open is building its mapping on.
type inFlightOpen struct {
	device  string
	mutable bool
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

	o.mu.Lock()
	o.ensureMaps()
	if existing, ok := o.mounts[mountKey(req.Pod.UID, req.Name)]; ok {
		o.mu.Unlock()
		if subtle.ConstantTimeCompare(existing.commitment[:], commitment[:]) != 1 {
			return ErrNotAuthorized
		}
		return nil
	}
	if len(o.mounts) >= o.maxMounts() {
		o.mu.Unlock()
		return ErrTooManyMounts
	}
	if o.deviceConflict(req.Device, req.Blob.Mutable) {
		o.mu.Unlock()
		return ErrVolumeInUse
	}
	// Reserve the device for the open's duration, so a conflicting open racing
	// this one is judged against it rather than against a mounts map it has
	// not landed in yet.
	inFlight := &inFlightOpen{device: req.Device, mutable: req.Blob.Mutable}
	o.opening[inFlight] = struct{}{}
	o.mu.Unlock()
	defer func() {
		o.mu.Lock()
		delete(o.opening, inFlight)
		o.mu.Unlock()
	}()

	m, err := o.open(ctx, req, key, commitment)
	if err != nil {
		return err
	}

	// A cancelled caller is one that has already posted its close (the sidecar
	// cancels the open before it does), so a mapping landing now would outlive
	// its pod with only the reaper behind it.
	if err := ctx.Err(); err != nil {
		o.teardown(ctx, m)
		return err
	}
	existing, err := o.publish(m)
	if err != nil {
		o.teardown(ctx, m)
		return err
	}
	if existing == nil {
		return nil
	}
	// A concurrent identical request won the race; keep its mapping and tear
	// this one down.
	o.teardown(ctx, m)
	if subtle.ConstantTimeCompare(existing.commitment[:], commitment[:]) != 1 {
		return ErrNotAuthorized
	}
	return nil
}

// publish takes ownership of a completed mount, returning the mount a
// concurrent request published first if there is one. Recording and publishing
// happen under one lock, so a close cannot land between them.
//
// A mount that cannot be recorded is not published: the next volumed closes an
// unrecorded mapping, so an unrecorded mount would be torn out from under its
// pod on the next restart.
func (o *Opener) publish(m *mount) (*mount, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	key := mountKey(m.pod.UID, m.name)
	if existing, ok := o.mounts[key]; ok {
		return existing, nil
	}
	if o.Records != nil {
		if err := o.Records.Put(recordFor(m)); err != nil {
			return nil, err
		}
	}
	o.mounts[key] = m
	return nil, nil
}

// Caller holds mu.
func (o *Opener) ensureMaps() {
	if o.mounts == nil {
		o.mounts = map[string]*mount{}
		o.opening = map[*inFlightOpen]struct{}{}
	}
}

// deviceConflict reports whether opening device in mode mutable conflicts with
// a live mount or an in-flight open. Caller holds mu.
func (o *Opener) deviceConflict(device string, mutable bool) bool {
	for inFlight := range o.opening {
		if inFlight.device == device && (inFlight.mutable || mutable) {
			return true
		}
	}
	for _, m := range o.mounts {
		if m.device == device && (m.mutable || mutable) {
			return true
		}
	}
	return false
}

// open runs the privileged steps, undoing everything it completed if a later
// step fails. A half-open volume leaves a device-mapper target holding the key
// in kernel memory with nothing owning it.
func (o *Opener) open(ctx context.Context, req Request, key []byte, commitment [sha256.Size]byte) (*mount, error) {
	target, err := o.Targets.Dir(req.Pod.UID, KubeVolumeName(req.Name))
	if err != nil {
		return nil, err
	}
	defer target.Close()

	var undo []func(context.Context)
	fail := func(err error) (*mount, error) {
		cleanup, cancel := cleanupContext(ctx)
		defer cancel()
		for _, u := range slices.Backward(undo) {
			u(cleanup)
		}
		return nil, err
	}

	lower := req.Device
	if !req.Blob.Unencrypted {
		cryptMapper := mapperName(cryptKind, req.Pod.UID, req.Name)
		if err := o.Ops.CryptOpen(ctx, req.Device, cryptMapper, key, !req.Blob.Mutable); err != nil {
			return fail(fmt.Errorf("volumed: open dm-crypt: %w", err))
		}
		undo = append(undo, func(ctx context.Context) { _ = o.Ops.CryptClose(ctx, cryptMapper) })
		lower = devPath(cryptMapper)
	}

	mode := modeFor(req.Blob.Mutable)
	if err := mode.open(ctx, o.Ops, req.Pod.UID, req.Name, lower, req.Blob, target); err != nil {
		return fail(err)
	}
	undo = append(undo, func(ctx context.Context) { _ = mode.close(ctx, o.Ops, req.Pod.UID, req.Name, target.Name()) })

	return &mount{
		pod:         req.Pod,
		name:        req.Name,
		commitment:  commitment,
		device:      req.Device,
		mutable:     req.Blob.Mutable,
		unencrypted: req.Blob.Unencrypted,
		target:      target.Name(),
	}, nil
}

// Close tears down one volume. Idempotent: a volume already gone is not an
// error, because teardown races kubelet removing the pod directory.
func (o *Opener) Close(ctx context.Context, podUID, name string) {
	o.closeVolume(ctx, mountKey(podUID, name))
}

// closeVolume takes the volume at key and tears it down, reporting whether it
// closed. Taking it is one critical section, so two closers of one volume
// cannot both run its teardown.
func (o *Opener) closeVolume(ctx context.Context, key string) bool {
	o.mu.Lock()
	m, ok := o.mounts[key]
	delete(o.mounts, key)
	o.mu.Unlock()
	if !ok {
		return false
	}
	return o.closeMount(ctx, key, m)
}

// ClosePod tears down every volume a pod holds — the sidecar's termination
// close, and the reaper's collection of a dead pod — and reports how many it
// closed.
func (o *Opener) ClosePod(ctx context.Context, podUID string) int {
	if podUID == "" {
		return 0
	}
	o.mu.Lock()
	doomed := map[string]*mount{}
	for k, m := range o.mounts {
		if m.pod.UID == podUID {
			doomed[k] = m
			delete(o.mounts, k)
		}
	}
	o.mu.Unlock()
	closed := 0
	for k, m := range doomed {
		if o.closeMount(ctx, k, m) {
			closed++
		}
	}
	return closed
}

// closeMount tears m down and reports success. A mapping that refuses to close
// keeps its record: it still holds the key and the device, so it must stay
// visible to deviceConflict and to the reaper, which retries it each sweep.
//
// INVARIANT: a published mount has a record. An Open of the same pod and
// volume racing this teardown publishes its own mapping under key, with the
// record this one must not then remove.
func (o *Opener) closeMount(ctx context.Context, key string, m *mount) bool {
	closed := o.teardown(ctx, m)
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, taken := o.mounts[key]; taken {
		return closed
	}
	if !closed {
		o.mounts[key] = m
		return false
	}
	o.removeRecord(m.pod.UID, m.name)
	return true
}

// teardown unwinds in reverse and does not stop at the first failure: the
// device-mapper targets hold the key, so a failed unmount must not leave them
// behind. It reports whether the base mapping — the layer holding the device,
// and the key when there is one — actually closed.
func (o *Opener) teardown(ctx context.Context, m *mount) bool {
	cleanup, cancel := cleanupContext(ctx)
	defer cancel()
	err := modeFor(m.mutable).close(cleanup, o.Ops, m.pod.UID, m.name, m.target)
	if m.unencrypted {
		return err == nil
	}
	return o.Ops.CryptClose(cleanup, m.base()) == nil
}

// Reconciliation is what Adopt did to this node's C8s mappings: the volumes it
// kept, the volumes and stray mappings it closed, and what refused to close or
// could not be read.
type Reconciliation struct {
	Adopted int
	Closed  int
	Stuck   []string
}

// Adopt reconciles the C8s mappings on this node with the records of the
// volumed that opened them.
//
// A recorded mapping whose pod is still on the node is kept, and from here on
// held and reaped exactly as if this process had opened it. Everything else
// goes: a volume whose pod is gone, a mapping no record covers — after a node
// reboot, or from a volumed that could not record its open — and a record
// naming no mapping. Nothing else on a node reaps a mapping, and until it is
// closed it holds the backing disk open.
//
// INVARIANT: the kernel has the last word. A mapping something still has
// mounted refuses to close, so a workload's volume cannot be pulled out from
// under it even when the records say it should go.
func (o *Opener) Adopt(ctx context.Context, live PodLiveness) Reconciliation {
	mappings, err := o.Ops.ListMappings(ctx)
	if err != nil {
		return Reconciliation{Stuck: []string{fmt.Sprintf("unreadable %s: %v", mapperDir, err)}}
	}
	var out Reconciliation
	records, err := o.listRecords()
	if err != nil {
		out.Stuck = append(out.Stuck, fmt.Sprintf("unreadable mount records: %v", err))
	}

	taken := o.takeRecorded(records, mappings, live)
	out.Adopted = len(taken.held)
	// Closing an adopted volume is the same teardown a pod that goes now gets.
	for _, m := range taken.gone {
		if !o.closeVolume(ctx, mountKey(m.pod.UID, m.name)) {
			out.Stuck = append(out.Stuck, m.base())
			continue
		}
		out.Closed++
	}
	strayClosed, strayStuck := o.closeStray(ctx, mappings, taken.ours)
	out.Closed += strayClosed
	out.Stuck = append(out.Stuck, strayStuck...)
	return out
}

// recorded is what the records said about this node's mappings: the mapper
// names this Opener now owns, the volumes whose pod is still there and the
// volumes to close.
type recorded struct {
	ours map[string]bool
	held []*mount
	gone []*mount
}

// takeRecorded holds every recorded volume whose mapping is still published,
// dropping the records that cover nothing.
func (o *Opener) takeRecorded(records []Record, mappings []string, live PodLiveness) recorded {
	published := map[string]bool{}
	for _, name := range mappings {
		published[name] = true
	}
	taken := recorded{ours: map[string]bool{}}
	for _, rec := range records {
		m, err := rec.mount()
		if err != nil || !published[m.base()] {
			o.removeRecord(rec.Pod.UID, rec.Volume)
			continue
		}
		o.adopt(m)
		taken.ours[m.base()] = true
		taken.ours[mapperName(verityKind, m.pod.UID, m.name)] = true
		if heldByLivePod(m, live) {
			taken.held = append(taken.held, m)
			continue
		}
		taken.gone = append(taken.gone, m)
	}
	return taken
}

// closeStray closes the C8s mappings this Opener does not own.
func (o *Opener) closeStray(ctx context.Context, mappings []string, ours map[string]bool) (int, []string) {
	closed := 0
	var stuck []string
	// verity is stacked on crypt and holds it open, so it goes first.
	for _, kind := range []string{verityKind, cryptKind} {
		prefix := "c8s-" + kind + "-"
		for _, name := range mappings {
			if ours[name] || !strings.HasPrefix(name, prefix) {
				continue
			}
			if err := o.closeMapping(ctx, kind, name); err != nil {
				stuck = append(stuck, name)
				continue
			}
			closed++
		}
	}
	return closed, stuck
}

// heldByLivePod reports whether a recorded volume's pod is still on the node.
// A pod whose liveness cannot be determined counts as there: the reaper asks
// again every sweep, while a volume torn down under a running workload does not
// come back.
func heldByLivePod(m *mount, live PodLiveness) bool {
	alive, err := live.Live(m.pod)
	return alive || err != nil
}

func (o *Opener) closeMapping(ctx context.Context, kind, mapper string) error {
	if kind == verityKind {
		return o.Ops.VerityClose(ctx, mapper)
	}
	return o.Ops.CryptClose(ctx, mapper)
}

// adopt holds a mapping an earlier volumed opened.
func (o *Opener) adopt(m *mount) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ensureMaps()
	o.mounts[mountKey(m.pod.UID, m.name)] = m
}

func (o *Opener) listRecords() ([]Record, error) {
	if o.Records == nil {
		return nil, nil
	}
	return o.Records.List()
}

// removeRecord drops a record whose volume is no longer this daemon's concern.
// A record that will not go is closed over at the next startup, which finds it
// naming no mapping.
func (o *Opener) removeRecord(podUID, volumeName string) {
	if o.Records != nil {
		_ = o.Records.Remove(podUID, volumeName)
	}
}

// Pods returns the distinct pods holding a volume, so teardown can ask which of
// them still exist.
func (o *Opener) Pods() []PodCgroup {
	o.mu.Lock()
	defer o.mu.Unlock()
	seen := map[string]struct{}{}
	var out []PodCgroup
	for _, m := range o.mounts {
		if _, dup := seen[m.pod.UID]; dup {
			continue
		}
		seen[m.pod.UID] = struct{}{}
		out = append(out, m.pod)
	}
	return out
}

// Len reports live volumes, for metrics and tests.
func (o *Opener) Len() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.mounts)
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

func mountKey(podUID, name string) string { return podUID + "/" + name }

// The layers of a volume's device stack, and the mapper-name prefixes Adopt
// matches on: crypt unless unencrypted, and verity above it when immutable.
const (
	cryptKind  = "crypt"
	verityKind = "verity"
)

// baseMapper names the mapping holding a volume's device.
func baseMapper(unencrypted bool, podUID, name string) string {
	if unencrypted {
		return mapperName(verityKind, podUID, name)
	}
	return mapperName(cryptKind, podUID, name)
}

// mapperName is scoped by pod so two pods opening the same volume get their own
// mappings, and one pod's teardown cannot remove another's.
func mapperName(kind, podUID, name string) string {
	return fmt.Sprintf("c8s-%s-%s-%s", kind, podUID, name)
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
