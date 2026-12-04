package nriimagepolicy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/containerd/nri/pkg/api"
)

// VerityStartDir holds one record per container whose create admission judged
// an fsVerityFile bind without its digest. The record names pid 0 until the
// start check has measured the digest and admitted the start, and then the
// created process it admitted. The runtime wrapper starts such a container only
// on a record naming its created process, and consumes it, so a start check the
// runtime skips when this plugin does not answer starts nothing
// (internal/cmds/c8srunc).
//
// INVARIANT: not under workload_claims.socket_dir, which pods mount, and no
// declaration binds it.
const VerityStartDir = "/run/nri-image-policy-verity-starts"

func newVerityStartRecords(dir string) *grantRecords {
	return &grantRecords{dir: dir, jsonKey: "verityStart"}
}

// awaitVerityStart records that ctr starts only once the start check admits
// it, when an fsVerityFile rule names one of its binds.
func (p *plugin) awaitVerityStart(ctr *api.Container) error {
	for _, m := range ctr.GetMounts() {
		if p.policy.declaresFSVerityFile(m.GetSource(), m.GetDestination()) {
			return p.verityStarts.note(ctr.GetId(), [][]string{{"0"}})
		}
	}
	p.verityStarts.remove(ctr.GetId())
	return nil
}

// releaseVerityStart lets the runtime start the process the start check just
// admitted, when create admission left it awaiting that check.
func (p *plugin) releaseVerityStart(ctr *api.Container) error {
	if p.verityStarts == nil || !VerityStartRecorded(p.verityStarts.dir, ctr.GetId()) {
		return nil
	}
	if ctr.GetPid() == 0 {
		return errors.New("the start check admitted a container with no created process")
	}
	return p.verityStarts.note(ctr.GetId(), [][]string{{strconv.FormatUint(uint64(ctr.GetPid()), 10)}})
}

// VerityStartRecorded reports whether containerID starts only on a start
// check's admission.
func VerityStartRecorded(dir, containerID string) bool {
	if !validContainerID(containerID) {
		return false
	}
	_, err := os.Lstat(filepath.Join(dir, containerID))
	return !os.IsNotExist(err)
}

// ConsumeVerityStart allows the one start of containerID's created process pid
// that the start check admitted, and nil for a container create admission did
// not hold to that check. An error refuses the start: no admission for this
// process, or a record this plugin did not write.
func ConsumeVerityStart(dir, containerID string, pid uint32) error {
	if !VerityStartRecorded(dir, containerID) {
		return nil
	}
	admitted, err := newVerityStartRecords(dir).read(containerID)
	if err != nil {
		return fmt.Errorf("the container's fs-verity start record is not one admission wrote: %w", err)
	}
	if pid == 0 || len(admitted) != 1 || len(admitted[0]) != 1 || admitted[0][0] != strconv.FormatUint(uint64(pid), 10) {
		return errors.New("no start check measured this process's fs-verity files")
	}
	return os.Remove(filepath.Join(dir, containerID))
}
