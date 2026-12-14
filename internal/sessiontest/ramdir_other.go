//go:build !linux

package sessiontest

import "testing"

// RAMDir is a directory of the test's own. Off Linux, where only tests run,
// an agent does not ask what backs the directory it stages in.
func RAMDir(t testing.TB) string {
	t.Helper()
	return t.TempDir()
}
