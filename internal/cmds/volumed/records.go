package volumed

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/volume"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
)

// Record is what volumed remembers about one volume it opened, in the state
// directory that outlives the process. The next volumed takes from it the
// commitment of the open, which the kernel does not keep, to answer the pod's
// repeated open.
type Record struct {
	Volume  string    `json:"volume"`
	Pod     PodCgroup `json:"pod"`
	Device  string    `json:"device"`
	Mutable bool      `json:"mutable"`
	// Unencrypted is omitted when false, so an encrypted volume's record reads
	// exactly as an earlier volumed wrote it.
	Unencrypted bool `json:"unencrypted,omitempty"`
	// Mapper is the mapping holding the device: the crypt mapping, with an
	// immutable volume's verity mapping above it derived from the pod and the
	// volume, or an unencrypted volume's verity mapping.
	Mapper string `json:"mapper"`
	Target string `json:"target"`
	// Commitment is the mapping's binding to the key and mode that opened it,
	// so a sidecar repeating its open after a restart is answered as the same
	// request rather than refused.
	Commitment string `json:"commitment"`
}

// MountRecords is volumed's memory of the volumes open on this node.
type MountRecords interface {
	Put(rec Record) error
	Remove(podUID, volumeName string) error
	List() ([]Record, error)
}

// FileRecords keeps one file per open volume under Dir.
type FileRecords struct {
	Dir string
}

func (f FileRecords) Put(rec Record) error {
	name, err := recordFile(rec.Pod.UID, rec.Volume)
	if err != nil {
		return err
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("volumed: encode mount record: %w", err)
	}
	if err := fileutil.WriteAtomic(filepath.Join(f.Dir, name), data, 0o600); err != nil {
		return fmt.Errorf("volumed: write mount record: %w", err)
	}
	return nil
}

func (f FileRecords) Remove(podUID, volumeName string) error {
	name, err := recordFile(podUID, volumeName)
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(f.Dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("volumed: remove mount record: %w", err)
	}
	return nil
}

// List returns the records in the state directory, at most one for a pod's
// volume: a file that is not named for a pod's volume, does not decode, or
// records another volume than its name says, is no record. A file named for a
// volume that cannot be read is an error: what it covers is not known.
func (f FileRecords) List() ([]Record, error) {
	entries, err := os.ReadDir(f.Dir)
	if err != nil {
		return nil, fmt.Errorf("volumed: read %s: %w", f.Dir, err)
	}
	var out []Record
	for _, e := range entries {
		podUID, volumeName, named := recordNamed(e.Name())
		if e.IsDir() || !named {
			continue
		}
		data, err := os.ReadFile(filepath.Join(f.Dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("volumed: read mount record %s: %w", e.Name(), err)
		}
		var rec Record
		if json.Unmarshal(data, &rec) != nil || rec.Pod.UID != podUID || rec.Volume != volumeName {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

const recordExt = ".json"

// recordFile names a record after the pod and the volume its mapping is scoped
// to. Both are validated: this is where they become a path written as root.
func recordFile(podUID, volumeName string) (string, error) {
	if !podUIDRE.MatchString(podUID) {
		return "", fmt.Errorf("volumed: pod uid %q is not a uuid", podUID)
	}
	if err := volume.ValidVolumeName(volumeName); err != nil {
		return "", fmt.Errorf("volumed: %w", err)
	}
	return podUID + "-" + volumeName + recordExt, nil
}

// recordNamed is the inverse of recordFile: it returns the pod and the volume
// a record file is named for, and false for a name recordFile does not make.
func recordNamed(file string) (string, string, bool) {
	const uidLen = 36
	stem, isRecord := strings.CutSuffix(file, recordExt)
	if !isRecord || len(stem) <= uidLen || stem[uidLen] != '-' {
		return "", "", false
	}
	podUID, volumeName := stem[:uidLen], stem[uidLen+1:]
	name, err := recordFile(podUID, volumeName)
	return podUID, volumeName, err == nil && name == file
}

// recordFor is the record of a live mount.
func recordFor(m *mount) Record {
	return Record{
		Volume:      m.name,
		Pod:         m.pod,
		Device:      m.device,
		Mutable:     m.mutable,
		Unencrypted: m.unencrypted,
		Mapper:      m.base(),
		Target:      m.target,
		Commitment:  hex.EncodeToString(m.commitment[:]),
	}
}

// commitmentFor is the record's commitment, when the record was written for
// m's layers and holds one; otherwise it is the zero commitment.
func (r Record) commitmentFor(m *mount) [sha256.Size]byte {
	var out [sha256.Size]byte
	if !r.describesLayersOf(m) {
		return out
	}
	commitment, err := hex.DecodeString(r.Commitment)
	if err != nil || len(commitment) != sha256.Size {
		return out
	}
	copy(out[:], commitment)
	return out
}

func (r Record) describesLayersOf(m *mount) bool {
	return r.Mutable == m.mutable && r.Unencrypted == m.unencrypted
}
