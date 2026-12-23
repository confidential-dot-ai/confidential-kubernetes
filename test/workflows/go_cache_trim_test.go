package workflows

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestRestoredBuildCacheIsNotTrimmed builds two packages into a build cache,
// ages the cache as a restore of an entry saved six days ago does, and
// builds one of them again. After keep-go-build-cache.sh the other's entries
// are still there; without it the go command trims them, which is what the
// script is for.
func TestRestoredBuildCacheIsNotTrimmed(t *testing.T) {
	const script = "../../.github/scripts/keep-go-build-cache.sh"
	// Go tracks this read so script-only changes invalidate cached test results.
	if _, err := os.ReadFile(script); err != nil {
		t.Fatal(err)
	}
	keep, err := filepath.Abs(script)
	if err != nil {
		t.Fatal(err)
	}
	entriesAfter := func(t *testing.T, kept bool) (before, after int) {
		module, cache := t.TempDir(), t.TempDir()
		for name, body := range map[string]string{
			"go.mod": "module probe\n\ngo 1.24\n",
			"a/a.go": "package a\n\nconst A = 1\n",
			"b/b.go": "package b\n\nconst B = 2\n",
		} {
			path := filepath.Join(module, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		build := func(pkgs ...string) {
			cmd := exec.CommandContext(t.Context(), "go", append([]string{"build"}, pkgs...)...)
			cmd.Dir = module
			cmd.Env = append(os.Environ(), "GOCACHE="+cache, "GOWORK=off", "GOFLAGS=", "GOTOOLCHAIN=local")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("go build %v: %v\n%s", pkgs, err, out)
			}
		}
		entries := func() int {
			n := 0
			_ = filepath.WalkDir(cache, func(path string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() && d.Name() != "trim.txt" && d.Name() != "README" {
					n++
				}
				return nil
			})
			return n
		}
		build("./a", "./b")
		before = entries()
		old := time.Now().Add(-6 * 24 * time.Hour)
		_ = filepath.WalkDir(cache, func(path string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				_ = os.Chtimes(path, old, old)
			}
			return nil
		})
		if err := os.WriteFile(filepath.Join(cache, "trim.txt"), []byte(strconv.FormatInt(old.Unix(), 10)), 0o600); err != nil {
			t.Fatal(err)
		}
		if kept {
			if out, err := exec.CommandContext(t.Context(), "bash", keep, cache).CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", script, err, out)
			}
		}
		build("./a")
		return before, entries()
	}

	if before, after := entriesAfter(t, false); after >= before {
		t.Skipf("this go command trimmed nothing from an aged cache (%d entries, then %d): nothing to keep", before, after)
	}
	if before, after := entriesAfter(t, true); after < before {
		t.Errorf("the kept cache went from %d entries to %d: the go command trimmed it", before, after)
	}

	// A cache miss restores no directory, and the script makes none.
	missing := filepath.Join(t.TempDir(), "none")
	if out, err := exec.CommandContext(t.Context(), "bash", keep, missing).CombinedOutput(); err != nil {
		t.Errorf("a missing directory: %v\n%s", err, out)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Error("the script made the missing directory")
	}
}
