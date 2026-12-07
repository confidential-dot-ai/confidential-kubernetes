package nriimagepolicy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/containerd/nri/pkg/api"
)

// StartRecordDir holds one record per container create admission holds to
// the start check. The record names pid 0 until the start check admitted the
// start, and then the created process it admitted. The runtime wrapper starts
// such a container only on a record naming its created process, and consumes
// it, so a start check the runtime skips when this plugin does not answer
// starts nothing (internal/cmds/c8srunc).
//
// INVARIANT: not under workload_claims.socket_dir, which pods mount, and no
// declaration binds it. The path and the JSON key predate records for
// containers without fs-verity binds; both stay for the records already on
// disk.
const StartRecordDir = "/run/nri-image-policy-verity-starts"

func newStartRecords(dir string) *grantRecords {
	return &grantRecords{dir: dir, jsonKey: "verityStart"}
}

// holdStart records that ctr starts only once the start check admits it, when
// an fsVerityFile rule names one of its binds.
func (p *plugin) holdStart(ctr *api.Container) error {
	for _, m := range ctr.GetMounts() {
		if p.policy.declaresFSVerityFile(m.GetSource(), m.GetDestination()) {
			return p.startRecords.note(ctr.GetId(), [][]string{{"0"}})
		}
	}
	p.startRecords.remove(ctr.GetId())
	return nil
}

// releaseStart lets the runtime start the process the start check just
// admitted, when create admission held it to that check.
func (p *plugin) releaseStart(ctr *api.Container) error {
	if p.startRecords == nil || !StartRecorded(p.startRecords.dir, ctr.GetId()) {
		return nil
	}
	if ctr.GetPid() == 0 {
		return errors.New("the start check admitted a container with no created process")
	}
	return p.startRecords.note(ctr.GetId(), [][]string{{strconv.FormatUint(uint64(ctr.GetPid()), 10)}})
}

// StartRecorded reports whether containerID starts only on a start check's
// admission.
func StartRecorded(dir, containerID string) bool {
	if !validContainerID(containerID) {
		return false
	}
	_, err := os.Lstat(filepath.Join(dir, containerID))
	return !os.IsNotExist(err)
}

// ConsumeStartRecord allows the one start of containerID's created process
// pid that the start check admitted, and nil for a container create admission
// did not hold to that check. An error refuses the start: no admission for
// this process, or a record this plugin did not write.
func ConsumeStartRecord(dir, containerID string, pid uint32) error {
	if !StartRecorded(dir, containerID) {
		return nil
	}
	admitted, err := newStartRecords(dir).read(containerID)
	if err != nil {
		return fmt.Errorf("the container's start record is not one admission wrote: %w", err)
	}
	if pid == 0 || len(admitted) != 1 || len(admitted[0]) != 1 || admitted[0][0] != strconv.FormatUint(uint64(pid), 10) {
		return errors.New("no start check admitted this process")
	}
	return os.Remove(filepath.Join(dir, containerID))
}
