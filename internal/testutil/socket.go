package testutil

import (
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/pathtest"
)

// SocketDir returns a short empty directory removed when the test ends, falling back to /tmp when TMPDIR is deep.
func SocketDir(t testing.TB) string {
	t.Helper()
	return pathtest.SocketDir(t)
}
