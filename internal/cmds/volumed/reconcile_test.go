package volumed

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// The kernel gives a volume's layers and pod. A record gives only the
// commitment, and only for the layers it was written for.
func TestAdoptTakesTheLayersFromTheKernelAndTheCommitmentFromARecordOfThem(t *testing.T) {
	t.Parallel()
	crypt := mapperName(cryptKind, testPodUID, "weights")
	tests := []struct {
		name              string
		arrange           func(ops *fakeOps, rec *Record)
		openErr           error
		withoutCommitment []string
	}{
		{
			name:    "a record of the kernel's layers",
			arrange: func(*fakeOps, *Record) {},
		},
		{
			name: "a record that names another cgroup",
			arrange: func(_ *fakeOps, rec *Record) {
				rec.Pod.Path = "/kubepods.slice/another.slice"
			},
		},
		{
			name: "a record that says mutable",
			arrange: func(_ *fakeOps, rec *Record) {
				rec.Mutable = true
			},
			openErr:           ErrNotAuthorized,
			withoutCommitment: []string{crypt},
		},
		{
			name: "a record that says mutable, of a volume no longer mounted",
			arrange: func(ops *fakeOps, rec *Record) {
				rec.Mutable = true
				clear(ops.mounted)
				clear(ops.mountSource)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newOps()
			first := testOpener(t, ops)
			recs := newRecords()
			first.Records = recs
			req := testRequest(t)
			if err := first.Open(t.Context(), req); err != nil {
				t.Fatalf("open: %v", err)
			}
			rec := recs.records[mountKey(req.Pod.UID, req.Name)]
			tc.arrange(ops, &rec)
			recs.records[mountKey(req.Pod.UID, req.Name)] = rec

			mustAdopt(t, restart(first, ops), podIsThere)
			restarted := restart(first, ops)
			if got := mustAdopt(t, restarted, podIsThere); !slices.Equal(got.WithoutCommitment, tc.withoutCommitment) {
				t.Fatalf("without a commitment = %v, want %v", got.WithoutCommitment, tc.withoutCommitment)
			}
			if pods := restarted.Pods(); len(pods) != 1 || pods[0] != testPod(testPodUID) {
				t.Fatalf("pods = %+v, want the pod the cgroup search finds", pods)
			}
			if err := restarted.Open(t.Context(), req); !errors.Is(err, tc.openErr) {
				t.Fatalf("the pod's repeated open: got %v, want %v", err, tc.openErr)
			}
			restarted.ClosePod(t.Context(), req.Pod.UID)
			if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
				t.Fatalf("crypt=%d verity=%d mounts=%d after the pod's close, want none; calls %s", c, v, m, ops.sequence())
			}
		})
	}
}

// layerReadOps is fakeOps whose kernel answers for one mapping as told.
type layerReadOps struct {
	*fakeOps
	mapper string
	found  bool
	err    error
}

func (l layerReadOps) MappingOf(ctx context.Context, mapper string) (Mapping, bool, error) {
	if mapper == l.mapper {
		return Mapping{}, l.found, l.err
	}
	return l.fakeOps.MappingOf(ctx, mapper)
}

// A volume the kernel cannot say is unmounted is held open until its pod closes it.
func TestAdoptHoldsAsOpenAVolumeItCannotTellIsMounted(t *testing.T) {
	t.Parallel()
	verity := mapperName(verityKind, testPodUID, "weights")
	tests := []struct {
		name    string
		arrange func(ops *fakeOps) DeviceOps
	}{
		{
			name: "the mount path cannot be looked at",
			arrange: func(ops *fakeOps) DeviceOps {
				ops.mountedErr = errors.New("the target cannot be read")
				return ops
			},
		},
		{
			name: "the top layer cannot be read",
			arrange: func(ops *fakeOps) DeviceOps {
				return layerReadOps{
					fakeOps: ops,
					mapper:  verity,
					err:     errors.New("sysfs is unreadable"),
				}
			},
		},
		{
			name: "the top layer went after the listing",
			arrange: func(ops *fakeOps) DeviceOps {
				return layerReadOps{
					fakeOps: ops,
					mapper:  verity,
					found:   false,
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ops := newOps()
			req := testRequest(t)
			restarted := openAndLoseTheRecord(t, ops, testOpener(t, ops), req)
			restarted.Ops = tc.arrange(ops)
			before := len(ops.calls)

			got := mustAdopt(t, restarted, podIsThere)
			if steps := ops.calls[before:]; !slices.Equal(steps, []string{"ListMappings"}) {
				t.Fatalf("Adopt ran %v, want only the listing", steps)
			}
			if want := []string{mapperName(cryptKind, testPodUID, req.Name)}; !slices.Equal(got.WithoutCommitment, want) {
				t.Fatalf("without a commitment = %v, want %v held as open", got.WithoutCommitment, want)
			}
			_ = restarted.Open(t.Context(), req)
			restarted.ClosePod(t.Context(), req.Pod.UID)
			if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
				t.Fatalf("crypt=%d verity=%d mounts=%d after the pod's open and close, want none; calls %s", c, v, m, ops.sequence())
			}
		})
	}
}

// Nothing mounted at the pod's path is an answer, whatever a layer says: the
// volume is not open.
func TestAdoptHoldsAsStuckAnUnmountedVolumeThoughALayerCannotBeRead(t *testing.T) {
	t.Parallel()
	ops := newOps()
	req := testRequest(t)
	restarted := openAndLoseTheRecord(t, ops, testOpener(t, ops), req)
	unmountBehindVolumed(ops, restarted, req, "")
	restarted.Ops = layerReadOps{
		fakeOps: ops,
		mapper:  mapperName(verityKind, testPodUID, req.Name),
		err:     errors.New("sysfs is unreadable"),
	}

	if got := mustAdopt(t, restarted, podIsThere); got.Adopted != 1 || len(got.WithoutCommitment) != 0 {
		t.Fatalf("adopted %d, open without a commitment %v; want the volume held and not open", got.Adopted, got.WithoutCommitment)
	}
}

// A volume is open when any of its layers is mounted at its pod's path.
func TestAdoptFindsTheMountedLayerAmongAllOfAVolumesLayers(t *testing.T) {
	t.Parallel()
	ops := newOps()
	first := testOpener(t, ops)
	first.Records = newRecords()
	req := testMutableRequest(t)
	if err := first.Open(t.Context(), req); err != nil {
		t.Fatalf("open: %v", err)
	}
	verity := mapperName(verityKind, testPodUID, req.Name)
	ops.verityOpen[verity] = true
	ops.verityLower[verity] = "/dev/vdq"

	restarted := restart(first, ops)
	mustAdopt(t, restarted, podIsThere)
	restarted.ClosePod(t.Context(), req.Pod.UID)
	if c, v, m := ops.leaked(); c != 0 || v != 0 || m != 0 {
		t.Fatalf("crypt=%d verity=%d mounts=%d after the pod's close, want none", c, v, m)
	}
}

// Each pod's volume is held with its own record, also when a pod has several
// volumes, or several pods have a volume of one name.
func TestAdoptHoldsEachPodsVolumeWithItsOwnRecord(t *testing.T) {
	t.Parallel()
	root, otherUID := conflictTree(t)
	ops := newOps()
	first := &Opener{Ops: ops, Targets: KubeletTargets{Root: root}, Records: FileRecords{Dir: t.TempDir()}}
	weights := testRequest(t)
	datasets := testMutableRequest(t)
	datasets.Name, datasets.Blob.Name = "datasets", "datasets"
	datasets.Device = "/dev/disk/by-id/virtio-c8s-vol-datasets"
	otherWeights := testUnencryptedRequest(t)
	otherWeights.Pod = testPod(otherUID)
	requests := []Request{weights, datasets, otherWeights}
	for _, req := range requests {
		if err := first.Open(t.Context(), req); err != nil {
			t.Fatalf("open %s of %s: %v", req.Name, req.Pod.UID, err)
		}
	}

	restarted := restart(first, ops)
	if got := mustAdopt(t, restarted, livenessFor{}); got.Adopted != 3 {
		t.Fatalf("adopted %d volumes, want 3", got.Adopted)
	}
	for _, req := range requests {
		if err := restarted.Open(t.Context(), req); err != nil {
			t.Fatalf("the repeated open of %s of %s: %v", req.Name, req.Pod.UID, err)
		}
	}
}
