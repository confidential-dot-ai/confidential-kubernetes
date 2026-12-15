//go:build unix

package fileutil

import (
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
)

func withZeroFileSizeLimit(t *testing.T, fn func()) {
	t.Helper()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	if old.Cur == 0 {
		t.Skip("RLIMIT_FSIZE already zero")
	}
	// Ignore SIGXFSZ so write(2) returns EFBIG instead of killing the process.
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	zero := syscall.Rlimit{Cur: 0, Max: old.Max}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &zero); err != nil {
		t.Skipf("setrlimit not permitted: %v", err)
	}
	defer func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
			t.Fatalf("restore rlimit: %v", err)
		}
	}()
	fn()
}

func TestWriteAtomicWriteFailureCleansUpTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")

	withZeroFileSizeLimit(t, func() {
		if err := WriteAtomic(path, []byte("x"), 0o644); err == nil {
			t.Fatal("expected write error with RLIMIT_FSIZE=0")
		}
	})

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("temp file not cleaned up, dir contains: %v", entries)
	}
}

func TestWriteNewWriteFailureCleansUpFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")

	withZeroFileSizeLimit(t, func() {
		if err := WriteNew(path, []byte("secret"), 0o600); !errors.Is(err, syscall.EFBIG) {
			t.Fatalf("WriteNew = %v, want EFBIG", err)
		}
	})

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("unfinished file not cleaned up, dir contains: %v", entries)
	}
}

func TestWriteTempWriteFailureCleansUpFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)

	withZeroFileSizeLimit(t, func() {
		if path, err := WriteTemp("c8s-fail-*.json", []byte("payload")); path != "" || !errors.Is(err, syscall.EFBIG) {
			t.Fatalf("WriteTemp = (%q, %v), want empty path and EFBIG", path, err)
		}
	})

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("unfinished temp file not cleaned up, dir contains: %v", entries)
	}
}
