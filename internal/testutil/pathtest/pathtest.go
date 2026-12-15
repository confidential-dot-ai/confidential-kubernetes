// Package pathtest provides filesystem path helpers for tests using only the Go standard library.
package pathtest

import (
	"os"
	"path/filepath"
	"testing"
)

// maxSocketDirLen leaves room for a socket filename inside Darwin's 104-byte sun_path limit.
const maxSocketDirLen = 70

// SocketDir returns a short absolute empty directory removed when the test ends, falling back to /tmp when TMPDIR is deep.
func SocketDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sock")
	if err != nil {
		t.Fatal(err)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			t.Error(rmErr)
		}
		t.Fatal(err)
	}
	dir = absDir
	if len(dir) > maxSocketDirLen {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
		dir, err = os.MkdirTemp("/tmp", "sock")
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

// RepoPath returns the path of elem under the repository root found from the working directory.
func RepoPath(elem ...string) string {
	dir, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	for {
		_, workErr := os.Stat(filepath.Join(dir, "go.work"))
		_, modErr := os.Stat(filepath.Join(dir, "go.mod"))
		if workErr == nil && modErr == nil {
			return filepath.Join(append([]string{dir}, elem...)...)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			panic("repository root not found above the test directory")
		}
		dir = parent
	}
}
