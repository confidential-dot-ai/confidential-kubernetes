package getcert

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
)

// Once run verifies the volume, swapping its path for another directory moves
// neither the key nor the state get-cert reads: every operation stays in the
// verified directory, and a set planted in the swapped-in one is never adopted.
func TestNodeVolumeStaysWithVerifiedDirectory(t *testing.T) {
	t.Parallel()
	for name, viaSymlink := range map[string]bool{
		"directory renamed away": false,
		"symlink re-pointed":     true,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base := ramBackedDir(t)
			held := filepath.Join(base, "held")
			other := filepath.Join(base, "other")
			for _, dir := range []string{held, other} {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			path := held
			if viaSymlink {
				path = filepath.Join(base, "volume")
				if err := os.Symlink(held, path); err != nil {
					t.Fatal(err)
				}
			}
			ca := newTestCA(t)
			plantedKey, plantedKeyPEM := testKey(t)
			planted := &credentials{volume: nodeVolume(t, other), instanceID: testInstanceID}
			if err := planted.publish(testGeneration(t, ca, plantedKey, plantedKeyPEM, testInstanceID, time.Hour), time.Now()); err != nil {
				t.Fatal(err)
			}

			v, err := credentialVolumeFor(filepath.Join(path, "tls.crt"), filepath.Join(path, "tls.key"), filepath.Join(path, "ca.crt"))
			if err != nil {
				t.Fatal(err)
			}
			v.root, err = cmdsutil.OpenRAMBackedDir("--key-path", v.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer v.root.Close()
			// Make path resolve to the planted set.
			if viaSymlink {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, path); err != nil {
					t.Fatal(err)
				}
			} else {
				held = filepath.Join(base, "renamed")
				if err := os.Rename(path, held); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(other, path); err != nil {
					t.Fatal(err)
				}
			}

			creds := &credentials{volume: v, instanceID: testInstanceID}
			var published *generation
			for _, ttl := range []time.Duration{time.Hour, 2 * time.Hour} {
				published, err = issueFor(ca, creds, ttl)
				if err != nil {
					t.Fatal(err)
				}
				if err := creds.publish(published, time.Now()); err != nil {
					t.Fatal(err)
				}
				if got, err := os.ReadFile(filepath.Join(held, "tls.key")); err != nil || !bytes.Equal(got, published.KeyPEM) {
					t.Fatalf("publish(ttl %v): verified directory key = %q, %v, want the published key", ttl, got, err)
				}
				if got, err := os.ReadFile(filepath.Join(path, "tls.key")); err != nil || !bytes.Equal(got, plantedKeyPEM) {
					t.Fatalf("publish(ttl %v): swapped-in key = %q, %v, want the planted key untouched", ttl, got, err)
				}
			}

			loaded, err := loadCredentials(v, testInstanceID)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.current == nil || !bytes.Equal(loaded.current.KeyPEM, published.KeyPEM) {
				t.Fatal("loadCredentials adopted a set other than the one published in the verified directory")
			}

			if err := withdrawGeneration(v); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(filepath.Join(held, pointerName)); !os.IsNotExist(err) {
				t.Fatalf("withdrawal left the verified directory's pointer: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(path, pointerName)); err != nil {
				t.Fatalf("withdrawal removed the swapped-in pointer: %v", err)
			}
		})
	}
}
