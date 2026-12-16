package pathtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSocketDirFallsBackForDeepTMPDIR(t *testing.T) {
	deep := filepath.Join(t.TempDir(), strings.Repeat("d", 80))
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", deep)

	dir := SocketDir(t)
	if len(dir) > maxSocketDirLen {
		t.Fatalf("SocketDir = %q (%d bytes), want <= %d bytes", dir, len(dir), maxSocketDirLen)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("SocketDir does not exist: %v", err)
	}
}

func TestSocketDirResolvesRelativeTMPDIR(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("TMPDIR", ".")

	dir := SocketDir(t)
	if !filepath.IsAbs(dir) {
		t.Fatalf("SocketDir = %q, want absolute path", dir)
	}
	if len(dir) > maxSocketDirLen {
		t.Fatalf("SocketDir = %q (%d bytes), want <= %d bytes", dir, len(dir), maxSocketDirLen)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("SocketDir does not exist: %v", err)
	}
}

func TestRepoPathFindsGoMod(t *testing.T) {
	want := RepoPath("go.work")
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("RepoPath(go.work) = %q: %v", want, err)
	}
	t.Chdir(RepoPath("test", "mock-ta"))
	if got := RepoPath("go.work"); got != want {
		t.Fatalf("RepoPath from nested module = %q, want %q", got, want)
	}
}
