//go:build !c8s_node

package worker

import (
	"bytes"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
)

// The image goes with every document it was admitted with, and every other
// entry stays as it was: on TDX also one that shares the image's launch digest
// and differs in a register.
func TestRemoveTakesOutOneWorkerImage(t *testing.T) {
	for _, family := range workerFamilies {
		t.Run(string(family), func(t *testing.T) {
			f := newAdmitFixture(t, family)
			next := remote.ImagePin{Name: "next", Digest: bytes.Repeat([]byte{0x78}, refvalues.DigestSize)}
			if family == teetypes.FamilyTDX {
				next.Digest = workerDigest
				next.Registers = map[int][]byte{1: workerRTMRs[1], 2: bytes.Repeat([]byte{0x73}, refvalues.DigestSize)}
			}
			old, second := f.in.WorkerImage, f.doc
			second.Kubernetes.APIServer = "second.k8s.example:443"

			f.in.WorkerImage = formatPins(t, family, next)
			f.in.Nodes = admitted(t, f, f.document).Nodes
			want, _ := refvalues.Parse(f.in.Nodes)
			f.in.WorkerImage = old
			f.in.Nodes = admitted(t, f, f.document).Nodes
			f.in.Nodes = admitted(t, f, marshalDocument(t, second)).Nodes

			r, err := Remove(old, f.in.Nodes)
			if err != nil {
				t.Fatal(err)
			}
			got, err := refvalues.Parse(r.Nodes)
			if err != nil {
				t.Fatal(err)
			}
			if missing, extra := refvalues.Diff(want, got); len(r.removed) != 2 || len(missing) != 0 || len(extra) != 0 {
				t.Fatalf("removed %q and kept %q, want the image's two entries gone and the server and the next image kept", r.removed, r.kept)
			}
			var report strings.Builder
			if err := r.Report(&report); err != nil {
				t.Fatal(err)
			}
			removed, kept, _ := strings.Cut(report.String(), "It still certifies:\n")
			if strings.Count(removed, "  worker-") != 2 || !strings.HasPrefix(kept, "  server\n  next-") {
				t.Fatalf("the report says:\n%s", report.String())
			}
			if again, err := Remove(old, r.Nodes); err != nil || !again.Empty() {
				t.Fatalf("a second removal = %+v, %v, want nothing to sign", again, err)
			}
		})
	}
}

func TestRemoveRefuses(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilyTDX)
	only := func(pins ...remote.ImagePin) []byte { return formatPins(t, teetypes.FamilyTDX, pins...) }
	bound := remote.ImagePin{Name: "worker", Digest: workerDigest, Registers: workerRTMRs, LaunchFileDigest: independentDigest(teetypes.FamilyTDX, f.document)}
	server, err := refvalues.Parse(f.in.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	both := only(server.Images[0], bound)
	for name, tc := range map[string]struct {
		image, nodes []byte
		says         string
	}{
		"the last node image":            {f.in.WorkerImage, only(bound), "only node image certified"},
		"an image without its registers": {only(remote.ImagePin{Name: "worker", Digest: workerDigest}), both, "has no RTMR["},
		"an entry of the set":            {only(bound), both, "binds a launch already"},
		"another TEE family":             {newAdmitFixture(t, teetypes.FamilySNP).in.WorkerImage, both, "holds one TEE family"},
	} {
		if r, err := Remove(tc.image, tc.nodes); err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %+v, %v, want an error that says %q", name, r, err, tc.says)
		}
	}
}
