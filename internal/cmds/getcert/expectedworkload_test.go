package getcert

import (
	"path/filepath"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/credvolume"
)

// get-cert records --expected-workload where the mesh endpoint reads it, on a
// node's volume and in a guest's alike.
func TestExpectedWorkloadReachesTheMeshEndpoint(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	node := credentialVolume{dir: dir, leafName: "tls.crt", keyName: "tls.key", caName: "ca.crt"}
	root := guestTempRoot(t)
	guest := guestRootVolume(root)
	for name, tc := range map[string]struct {
		volume credentialVolume
		dir    string
	}{
		"node":  {node, dir},
		"guest": {guest, root.Name()},
	} {
		if err := writeExpectedWorkload(tc.volume, "api"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		reader, err := credvolume.For(filepath.Join(tc.dir, "tls.crt"), filepath.Join(tc.dir, "tls.key"), filepath.Join(tc.dir, "ca.crt"))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := reader.ExpectedWorkload(); err != nil || got != "api" {
			t.Fatalf("%s: the mesh endpoint reads %q, %v, want api", name, got, err)
		}
	}
}
