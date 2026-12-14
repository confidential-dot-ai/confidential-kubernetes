package testutil

import (
	"os"
	"testing"
)

// SocketDir returns an empty directory under TMPDIR, removed when the test
// ends, for unix sockets. A socket path must fit sun_path (108 bytes on Linux,
// 104 on Darwin). Unlike t.TempDir, it leaves out the test's name, up to 64
// bytes; TMPDIR's own depth still counts.
func SocketDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
