package workflows

import (
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/mod/module"
)

// The Go module proxy refuses a release holding a file a module zip refuses.
func TestTrackedFilesFitAGoModuleZip(t *testing.T) {
	const repoRoot = "../.."
	rerunWhenCheckoutChanges(t, repoRoot)
	for _, path := range trackedFiles(t, repoRoot) {
		if err := module.CheckFilePath(path); err != nil {
			t.Error(err)
		}
	}
}

func trackedFiles(t *testing.T, root string) []string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", "ls-files", "-z")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	return strings.FieldsFunc(string(out), isNUL)
}

func isNUL(r rune) bool { return r == 0 }
