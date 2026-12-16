//go:build unix

package fileutil

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

const fsizeChildEnv = "C8S_TEST_FSIZE_CHILD_DIR"

// withZeroFileSizeLimit runs write(dir) with RLIMIT_FSIZE=0 in a re-exec'ed
// child of the calling test and fails t unless write returns nil. The limit
// is process-wide: zeroed here, it fails any harness testlog flush that lands
// in the window, and where that lands shifts with the length of logged paths.
// The child runs without a testlog and reports on stdout, a pipe the limit
// does not cover.
func withZeroFileSizeLimit(t *testing.T, dir string, write func(dir string) error) {
	t.Helper()
	if childDir := os.Getenv(fsizeChildEnv); childDir != "" {
		fmt.Println(zeroLimitVerdict(childDir, write))
		t.SkipNow() // the parent asserts on dir
	}

	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), fsizeChildEnv+"="+dir)
	out, _ := cmd.CombinedOutput()
	switch {
	case bytes.Contains(out, []byte("FSIZE_CHILD_OK")):
	case bytes.Contains(out, []byte("FSIZE_CHILD_SKIP")):
		t.Skipf("child could not zero RLIMIT_FSIZE:\n%s", out)
	default:
		t.Fatalf("write under RLIMIT_FSIZE=0 did not fail as expected; child output:\n%s", out)
	}
}

func zeroLimitVerdict(dir string, write func(dir string) error) string {
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		return fmt.Sprint("FSIZE_CHILD_SKIP getrlimit: ", err)
	}
	if old.Cur == 0 {
		return "FSIZE_CHILD_SKIP RLIMIT_FSIZE already zero"
	}
	// The Go runtime catches and drops SIGXFSZ, so write(2) returns EFBIG.
	zero := syscall.Rlimit{Cur: 0, Max: old.Max}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &zero); err != nil {
		return fmt.Sprint("FSIZE_CHILD_SKIP setrlimit: ", err)
	}
	err := write(dir)
	_ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old)
	if err != nil {
		return fmt.Sprint("FSIZE_CHILD_FAIL ", err)
	}
	return "FSIZE_CHILD_OK"
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("unfinished file not cleaned up, dir contains: %v", entries)
	}
}

func TestWriteAtomicWriteFailureCleansUpTemp(t *testing.T) {
	dir := t.TempDir()
	withZeroFileSizeLimit(t, dir, func(dir string) error {
		if err := WriteAtomic(filepath.Join(dir, "out.txt"), []byte("x"), 0o644); err == nil {
			return errors.New("WriteAtomic succeeded, want a write error")
		}
		return nil
	})
	assertEmptyDir(t, dir)
}

func TestWriteNewWriteFailureCleansUpFile(t *testing.T) {
	dir := t.TempDir()
	withZeroFileSizeLimit(t, dir, func(dir string) error {
		if err := WriteNew(filepath.Join(dir, "key"), []byte("secret"), 0o600); !errors.Is(err, syscall.EFBIG) {
			return fmt.Errorf("WriteNew = %v, want EFBIG", err)
		}
		return nil
	})
	assertEmptyDir(t, dir)
}

func TestWriteTempWriteFailureCleansUpFile(t *testing.T) {
	dir := t.TempDir()
	withZeroFileSizeLimit(t, dir, func(dir string) error {
		t.Setenv("TMPDIR", dir) // runs in the child, aimed at the parent's dir
		if path, err := WriteTemp("c8s-fail-*.json", []byte("payload")); path != "" || !errors.Is(err, syscall.EFBIG) {
			return fmt.Errorf("WriteTemp = (%q, %v), want empty path and EFBIG", path, err)
		}
		return nil
	})
	assertEmptyDir(t, dir)
}
