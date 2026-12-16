package testutil

import (
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/pathtest"
)

// RepoPath returns the path of elem under the repository root, found from the
// test's working directory.
func RepoPath(elem ...string) string {
	return pathtest.RepoPath(elem...)
}
