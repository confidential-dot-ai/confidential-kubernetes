package volumed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

// Adopt holds every pod's volume the kernel has a mapping of, as the kernel
// shows it, with the commitment of a record written for its layers. It closes
// the C8s mappings named for no pod's volume and removes the records of volumes
// with no mapping. It changes nothing when it cannot read mappings or records.
//
// INVARIANT: Adopt unmounts nothing, and closes no mapping of a pod's volume.
func (o *Opener) Adopt(ctx context.Context, live PodLiveness) (Reconciliation, error) {
	mappings, err := o.Ops.Mappings(ctx)
	if err != nil {
		return Reconciliation{}, err
	}
	records, err := o.listRecords()
	if err != nil {
		return Reconciliation{}, err
	}

	volumes, notVolumes := volumesOf(mappings)
	shared, notVolumes := o.adoptShared(ctx, notVolumes, records, live)
	var out Reconciliation
	out.Closed, out.Stuck = o.closeStray(ctx, notVolumes)
	for _, m := range volumes {
		o.describe(ctx, m, records, live)
		if isOpenWithoutCommitment(m) {
			out.WithoutCommitment = append(out.WithoutCommitment, m.base())
		}
	}
	volumes = append(volumes, shared...)
	o.mu.Lock()
	o.mounts = append(o.mounts, volumes...)
	o.mu.Unlock()
	out.Adopted = len(volumes)
	o.removeRecordsWithoutVolume(records, volumes)
	return out, nil
}

// adoptShared holds the pods' mounts of the shared stacks the records name, and
// the stacks under them, as the kernel shows them. It returns the mappings that
// are neither, for closing as strays: a shared stack no record names has no
// commitment to check a later open against.
func (o *Opener) adoptShared(ctx context.Context, mappings []string, records []Record, live PodLiveness) ([]*mount, []string) {
	var mounts []*mount
	for _, rec := range records {
		name, tag, ok := sharedVolumeOf(rec.Mapper)
		commitment, err := hex.DecodeString(rec.Commitment)
		if !ok || name != rec.Volume || rec.Mutable || !slices.Contains(mappings, rec.Mapper) ||
			err != nil || len(commitment) != sha256.Size {
			continue
		}
		m := &mount{pod: podByUID(live, rec.Pod.UID), name: name, device: rec.Device, unencrypted: rec.Unencrypted}
		copy(m.commitment[:], commitment)
		if sharedTag(m.commitment) != tag {
			continue
		}
		o.mu.Lock()
		s, err := o.acquireShared(m)
		o.mu.Unlock()
		if err != nil {
			continue
		}
		m.shared = s
		o.placeAt(ctx, m, o.Targets.Path(m.pod.UID, KubeVolumeName(m.name)))
		mounts = append(mounts, m)
	}

	var rest []string
	for _, mapper := range mappings {
		name, tag, ok := sharedVolumeOf(mapper)
		if !ok || o.shared[sharedMapperName(verityKind, name, tag)] == nil {
			rest = append(rest, mapper)
		}
	}
	for _, s := range o.shared {
		for _, l := range s.layers() {
			if !slices.Contains(mappings, l.mapper()) {
				break
			}
			s.built++
		}
		if s.built == len(s.layers()) && o.lingerFor(s) > 0 {
			s.held = o.holdShared(ctx, s) == nil
		}
	}
	return mounts, rest
}

// volumesOf returns a volume for each pod's volume the mappings are named for,
// with the layers listed for it, and the mappings named for no pod's volume.
func volumesOf(mappings []string) ([]*mount, []string) {
	var volumes []*mount
	var notVolumes []string
	for _, mapper := range mappings {
		podUID, name, isVolume := volumeOf(mapper)
		switch {
		case !isVolume:
			notVolumes = append(notVolumes, mapper)
		case !slices.ContainsFunc(volumes, isPodVolume(podUID, name)):
			volumes = append(volumes, volumeListed(mappings, podUID, name))
		}
	}
	return volumes, notVolumes
}

func isPodVolume(podUID, name string) func(*mount) bool {
	return func(m *mount) bool {
		return m.pod.UID == podUID && m.name == name
	}
}

// volumeListed is the volume of the listed mappings: crypt alone is mutable,
// verity alone is unencrypted, and both are immutable.
func volumeListed(mappings []string, podUID, name string) *mount {
	m := &mount{
		pod:         PodCgroup{UID: podUID},
		name:        name,
		mutable:     !slices.Contains(mappings, mapperName(verityKind, podUID, name)),
		unencrypted: !slices.Contains(mappings, mapperName(cryptKind, podUID, name)),
	}
	m.built = len(m.layers())
	return m
}

// describe fills in a listed volume's pod, device, commitment and mount.
func (o *Opener) describe(ctx context.Context, m *mount, records []Record, live PodLiveness) {
	m.pod = podByUID(live, m.pod.UID)
	m.device = o.diskUnder(ctx, m)
	m.commitment = commitmentOf(records, m)
	o.placeAt(ctx, m, o.Targets.Path(m.pod.UID, KubeVolumeName(m.name)))
}

// diskUnder is the device under the base mapping, or "" when the kernel cannot say.
func (o *Opener) diskUnder(ctx context.Context, m *mount) string {
	base, found, err := o.Ops.MappingOf(ctx, m.base())
	if err != nil || !found {
		return ""
	}
	return base.Lower
}

// commitmentOf is the commitment of the volume's record, or zero without one.
func commitmentOf(records []Record, m *mount) [sha256.Size]byte {
	i := slices.IndexFunc(records, isRecordOf(m))
	if i < 0 {
		return [sha256.Size]byte{}
	}
	return records[i].commitmentFor(m)
}

func isRecordOf(m *mount) func(Record) bool {
	return func(rec Record) bool {
		return rec.Pod.UID == m.pod.UID && rec.Volume == m.name
	}
}

// placeAt holds the volume as open at target when its own filesystem may be
// mounted there, and as stuck, with no target, otherwise.
//
// INVARIANT: the target is where one of the volume's layers is, or may be, mounted.
func (o *Opener) placeAt(ctx context.Context, m *mount, target string) {
	if !o.mayBeMountedAt(ctx, m, target) {
		m.stage = mountStuck
		return
	}
	m.stage = mountPublished
	m.target = target
}

// mayBeMountedAt reports whether one of the volume's layers is mounted at
// target, or the kernel cannot say whether one is.
func (o *Opener) mayBeMountedAt(ctx context.Context, m *mount, target string) bool {
	device, mounted, err := o.Ops.MountedDevice(ctx, target)
	if err != nil || !mounted {
		return err != nil
	}
	devices, readable := o.layerDevices(ctx, m)
	return !readable || slices.Contains(devices, device)
}

// layerDevices returns each layer's device number, or false when one is unknown.
func (o *Opener) layerDevices(ctx context.Context, m *mount) ([]uint64, bool) {
	var devices []uint64
	for _, l := range m.layers() {
		mapping, found, err := o.Ops.MappingOf(ctx, l.mapper())
		if err != nil || !found {
			return nil, false
		}
		devices = append(devices, mapping.Dev)
	}
	return devices, true
}

func isOpenWithoutCommitment(m *mount) bool {
	return m.stage == mountPublished && m.commitment == [sha256.Size]byte{}
}

func (o *Opener) removeRecordsWithoutVolume(records []Record, volumes []*mount) {
	for _, rec := range records {
		if !slices.ContainsFunc(volumes, isPodVolume(rec.Pod.UID, rec.Volume)) {
			_ = o.removeRecord(rec.Pod.UID, rec.Volume)
		}
	}
}
