//go:build linux

package sessiontest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
)

// RAMDir is a directory of the test's own that only memory backs. A guest's
// agent keeps credentials nowhere else, and says so when it stages. A test's
// temporary directory is one where /tmp is a tmpfs; where /tmp is on a disk,
// as on most machines that run tests, /dev/shm gives one.
func RAMDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if ramBacked(dir) == nil {
		return dir
	}
	// As a test's temporary directory is laid out: a parent of the test's
	// alone, and in it a directory as open as the umask leaves it.
	parent, err := os.MkdirTemp("/dev/shm", "c8s-session-test-")
	if err != nil {
		t.Fatalf("a test that stages credentials needs a directory in memory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	dir = filepath.Join(parent, "001")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := ramBacked(dir); err != nil {
		t.Fatalf("a test that stages credentials needs a directory in memory: %v", err)
	}
	return dir
}

func ramBacked(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return fileutil.RequireRAMBackedRoot(root)
}
