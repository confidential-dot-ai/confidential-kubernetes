package nriimagepolicy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	"github.com/containerd/nri/pkg/api"
)

// StartRecordDir holds one record per container create admission validated.
// The record names pid 0 until the start check admitted the start, and then
// the created process it admitted. The runtime wrapper starts a container,
// the pod sandbox aside, only on a record naming its created process, and
// consumes it, so a start check the runtime skips while this plugin is
// disconnected starts nothing (internal/cmds/c8srunc).
//
// INVARIANT: not under workload_claims.socket_dir, which pods mount, and no
// declaration binds it. The path and the JSON key predate records for
// containers without fs-verity binds; both stay for the records already on
// disk.
const StartRecordDir = "/run/nri-image-policy-verity-starts"

// startRecordDir is where the plugin keeps them; tests point it elsewhere.
var startRecordDir = StartRecordDir

func newStartRecords(dir string) *grantRecords {
	return &grantRecords{dir: dir, jsonKey: "verityStart"}
}

// holdStart records that ctr starts only once the start check admits it.
func (p *plugin) holdStart(ctr *api.Container) error {
	return p.startRecords.note(ctr.GetId(), [][]string{{"0"}})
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

// startUnchecked reports whether ctr has a start record no start check
// released. A record this plugin cannot read counts as unreleased.
func (p *plugin) startUnchecked(ctr *api.Container) (bool, error) {
	if p.startRecords == nil || !StartRecorded(p.startRecords.dir, ctr.GetId()) {
		return false, nil
	}
	record, err := p.startRecords.read(ctr.GetId())
	if err != nil {
		return true, err
	}
	if len(record) != 1 || len(record[0]) != 1 {
		return true, nil
	}
	pid, err := strconv.ParseUint(record[0][0], 10, 32)
	return err != nil || pid == 0, nil
}

// sweepStartRecords removes the records of containers the runtime does not
// list: removed while this plugin was disconnected, exited, which containerd's
// CRI never starts again, or unknown. A containerd restart can report an
// unknown container created again; the wrapper then refuses its start and
// containerd marks it exited with a start error. The kubelet replaces it only
// under restartPolicy Always or OnFailure, after its backoff. Under Never the
// container stays exited, and the pod fails once its other containers end.
func (p *plugin) sweepStartRecords(ctrs []*api.Container) error {
	if p.startRecords == nil {
		return nil
	}
	dir := p.startRecords.dir
	if err := requireOwnerOnly(dir, true); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	listed := make(map[string]bool, len(ctrs))
	for _, ctr := range ctrs {
		listed[ctr.GetId()] = true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		id := entry.Name()
		if listed[id] || !validContainerID(id) || !entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, id)
		if err := requireOwnerOnly(path, false); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// StartRecorded reports whether dir holds, or may hold, a start record for
// containerID: any entry but a missing one counts.
func StartRecorded(dir, containerID string) bool {
	if !validContainerID(containerID) {
		return false
	}
	_, err := os.Lstat(filepath.Join(dir, containerID))
	return !os.IsNotExist(err)
}

// ConsumeStartRecord allows the one start of containerID's created process
// pid that the start check admitted. An error refuses the start: no record,
// no admission for this process, or a record this plugin did not write.
func ConsumeStartRecord(dir, containerID string, pid uint32) error {
	if !StartRecorded(dir, containerID) {
		return errors.New("the container has no start record: create admission did not validate it")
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
