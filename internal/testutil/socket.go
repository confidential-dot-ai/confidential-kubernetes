package testutil

import (
	"os"
	"testing"
)

// SocketDir returns an empty directory, removed when the test ends, whose path
// leaves room for a unix socket name. A socket path must fit sun_path (108
// bytes on Linux, 104 on Darwin), and t.TempDir puts the test's name, up to 64
// bytes, under TMPDIR, which some runners set deep in their work folder.
func SocketDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
