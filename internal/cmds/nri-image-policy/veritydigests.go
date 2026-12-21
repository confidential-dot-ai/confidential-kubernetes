package nriimagepolicy

import (
	"context"
	"errors"
	"io/fs"
	"sync"

	"github.com/containerd/nri/pkg/api"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// verityDigestDir holds, per container, the fs-verity digests its start check
// measured, as destination and digest pairs. A check of running containers
// that cannot measure a file, because the container has no live process or
// the measurement did not finish, reads the digest from here: a bind holds the
// file itself, whose fs-verity digest the kernel enforces, so the digest
// measured before the container ran still names what it reads. The records
// outlive this plugin, so a restart keeps each container's evidence.
//
// INVARIANT: not under workload_claims.socket_dir, which pods mount, and no
// declaration binds it. Tests point it elsewhere.
var verityDigestDir = "/run/nri-image-policy-verity-digests"

func newVerityDigestRecords(dir string) *grantRecords {
	return &grantRecords{dir: dir, jsonKey: "verityDigests"}
}

// noteVerityDigests records the digests the start check in ctx measured for
// ctr. A record it cannot write leaves ctr's later checks to measure again.
func (p *plugin) noteVerityDigests(ctx context.Context, ctr *api.Container) {
	if err := p.verityDigests.note(ctr.GetId(), verityCheckOf(ctx).measured(ctr.GetId())); err != nil {
		p.logger.Error("cannot record the container's fs-verity digests; a check that cannot measure its files judges them on their source alone", "container", ctr.GetId(), "error", err)
	}
}

// recordedVerityDigest is the digest ctr's start check measured for the file
// at destination, "" when it has none or the record fails requireOwnerOnly.
func recordedVerityDigest(records *grantRecords, containerID, destination string) (string, error) {
	if records == nil {
		return "", nil
	}
	pairs, err := records.read(containerID)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for _, pair := range pairs {
		if len(pair) == 2 && pair[0] == destination && allowlist.CanonicalVerityDigest(pair[1]) {
			return pair[1], nil
		}
	}
	return "", nil
}

// recordHolds counts, per container, the checks of running containers that
// may still read its digest record. A record removed while held stays until
// the last of them releases it.
type recordHolds struct {
	mu      sync.Mutex
	held    map[string]int
	removed map[string]bool
}

func (h *recordHolds) hold(ctrs []*api.Container) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.held == nil {
		h.held, h.removed = map[string]int{}, map[string]bool{}
	}
	for _, ctr := range ctrs {
		h.held[ctr.GetId()]++
	}
}

func (h *recordHolds) release(records *grantRecords, ctrs []*api.Container) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, ctr := range ctrs {
		id := ctr.GetId()
		if h.held[id] > 1 {
			h.held[id]--
			continue
		}
		delete(h.held, id)
		if h.removed[id] {
			delete(h.removed, id)
			records.remove(id)
		}
	}
}

// remove removes the container's record, or leaves it to the last release
// while a check holds it.
func (h *recordHolds) remove(records *grantRecords, containerID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.held[containerID] > 0 {
		h.removed[containerID] = true
		return
	}
	records.remove(containerID)
}
