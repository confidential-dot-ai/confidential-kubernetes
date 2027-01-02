package fileutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A half-written set is worse than none: the caller would launch from a
// directory missing one of the files that only make sense together.
func TestWriteNewDirLeavesNothingBehindOnFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	err := WriteNewDir(dir, 0o755, []NewFile{
		{Name: "config.yaml", Data: []byte("a"), Mode: 0o644},
		{Name: "nested/pin.json", Data: []byte("b"), Mode: 0o644},
	})
	if err == nil {
		t.Fatal("WriteNewDir accepted a file it cannot write")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("output directory survived a failed write: %v", err)
	}
}

func TestWriteNewDirRefusesAnExistingDirectory(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := []NewFile{{Name: "config.yaml", Data: []byte("a"), Mode: 0o644}}
	if err := WriteNewDir(dir, 0o755, files); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing directory: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "existing" {
		t.Fatalf("refusal changed the directory: %v, %v", entries, err)
	}
}

func TestWriteNewDirRefusesADuplicateMember(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	file := NewFile{Name: "config.yaml", Data: []byte("a"), Mode: 0o644}
	if err := WriteNewDir(dir, 0o755, []NewFile{file, file}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("duplicate member: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("output directory survived a failed write: %v", err)
	}
}

func TestWriteNewDirBareNameWithModes(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	files := []NewFile{{Name: "secret", Data: []byte("a"), Mode: 0o600}}
	if err := WriteNewDir("out/", 0o700, files); err != nil {
		t.Fatal(err)
	}
	created, err := os.Stat(filepath.Join(dir, "out"))
	if err != nil || created.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %v, %v", created, err)
	}
	secret, err := os.Stat(filepath.Join(dir, "out", "secret"))
	if err != nil || secret.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v, %v", secret, err)
	}
}

// The kernel resolves link before the "..", so link/../out is other/out.
func TestWriteNewDirWritesIntoTheDirectoryItCreated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires unprivileged symlinks")
	}
	base := t.TempDir()
	local := filepath.Join(base, "local")
	other := filepath.Join(base, "other")
	if err := os.MkdirAll(filepath.Join(other, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	lexicalTwin := filepath.Join(local, "out")
	if err := os.MkdirAll(lexicalTwin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, "sub"), filepath.Join(local, "link")); err != nil {
		t.Fatal(err)
	}
	files := []NewFile{{Name: "config.yaml", Data: []byte("a"), Mode: 0o644}}
	if err := WriteNewDir(local+"/link/../out/", 0o755, files); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(other, "out", "config.yaml")); err != nil || string(got) != "a" {
		t.Fatalf("file in the created directory: %q, %v", got, err)
	}
	if entries, err := os.ReadDir(lexicalTwin); err != nil || len(entries) != 0 {
		t.Fatalf("lexical twin received %d entries, %v", len(entries), err)
	}
}

// A failed write removes the directory WriteNewDir made, not the one dir
// names after link is repointed.
func TestWriteNewDirCleansUpTheDirectoryItCreated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires unprivileged symlinks")
	}
	base := t.TempDir()
	firstTarget := filepath.Join(base, "first")
	laterTarget := filepath.Join(base, "later")
	if err := os.Mkdir(firstTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(laterTarget, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	laterFile := filepath.Join(laterTarget, "out", "kept")
	if err := os.WriteFile(laterFile, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(firstTarget, link); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("write failed")
	repointLinkThenFail := func(*os.Root, NewFile) error {
		if err := errors.Join(os.Remove(link), os.Symlink(laterTarget, link)); err != nil {
			t.Fatal(err)
		}
		return injected
	}
	files := []NewFile{{Name: "config.yaml", Data: []byte("a"), Mode: 0o644}}
	if err := writeNewDir(filepath.Join(link, "out"), 0o755, files, repointLinkThenFail); !errors.Is(err, injected) {
		t.Fatalf("failed write: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(firstTarget, "out")); !os.IsNotExist(err) {
		t.Fatalf("created directory survived a failed write: %v", err)
	}
	if got, err := os.ReadFile(laterFile); err != nil || string(got) != "kept" {
		t.Fatalf("cleanup followed the repointed link: %q, %v", got, err)
	}
}

func TestWriteNewDirReportsAFailedCleanup(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires a directory mode that denies the caller")
	}
	parent := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	injected := errors.New("write failed")
	lockParentThenFail := func(*os.Root, NewFile) error {
		if err := os.Chmod(parent, 0o500); err != nil {
			t.Fatal(err)
		}
		return injected
	}
	files := []NewFile{{Name: "config.yaml", Data: []byte("a"), Mode: 0o644}}
	err := writeNewDir(filepath.Join(parent, "out"), 0o755, files, lockParentThenFail)
	if !errors.Is(err, injected) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("failed write and cleanup: %v", err)
	}
}

func TestWriteNewDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "entry")
	if err := WriteNewDurable(path, []byte("signed"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", info, err)
	}
	if err := WriteNewDurable(path, []byte("again"), 0o600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing path: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "signed" {
		t.Fatalf("refusal changed the file: %q, %v", got, err)
	}
}

func TestWriteNewDurableBareFilename(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := WriteNewDurable("entry", []byte("signed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "entry")); err != nil || string(got) != "signed" {
		t.Fatalf("entry in the working directory: %q, %v", got, err)
	}
}

func TestWriteNew(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := WriteNew(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "secret" {
		t.Fatalf("content = %q, %v", got, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
	if err := WriteNew(path, []byte("again"), 0o600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing path: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "secret" {
		t.Fatalf("refusal changed the file: %q, %v", got, err)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "dangling")
		if err := os.Symlink(filepath.Join(dir, "missing"), link); err != nil {
			t.Fatal(err)
		}
		if err := WriteNew(link, []byte("through-link"), 0o600); !errors.Is(err, os.ErrExist) {
			t.Fatalf("dangling symlink: %v", err)
		}
	}
}

func TestWriteNewCloseFailureCleansUpFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	injected := errors.New("close failed")
	err := writeNew(path, []byte("secret"), 0o600, func(f *os.File) error {
		_ = f.Close()
		return injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("writeNew = %v, want %v", err, injected)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("unfinished file survived close failure: %v", statErr)
	}
}

// The kernel resolves a symlink before the ".." after it, so the entry lands
// in the link target's parent: that directory is the one to sync and clean.
func TestWriteNewDurableSyncsTheDirectoryTheKernelResolved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires directory syncing and unprivileged symlinks")
	}
	base := t.TempDir()
	local := filepath.Join(base, "local")
	other := filepath.Join(base, "other")
	if err := os.MkdirAll(filepath.Join(other, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(local, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, "sub"), filepath.Join(local, "link")); err != nil {
		t.Fatal(err)
	}
	path := local + "/link/../entry"
	holder, err := os.Stat(other)
	if err != nil {
		t.Fatal(err)
	}

	var synced []os.FileInfo
	record := func(f *os.File) error {
		info, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		synced = append(synced, info)
		return f.Sync()
	}
	if err := writeNewDurable(path, []byte("signed"), 0o600, record); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(other, "entry")); err != nil || string(got) != "signed" {
		t.Fatalf("entry in the resolved directory: %q, %v", got, err)
	}
	if len(synced) != 2 || !synced[0].Mode().IsRegular() || !os.SameFile(synced[1], holder) {
		t.Fatalf("synced %d handles; the second must be the directory holding the entry", len(synced))
	}

	// A failed directory sync removes the entry from that same directory, even
	// when the path has come to name another one by then.
	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.MkdirAll(filepath.Join(elsewhere, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(elsewhere, "again")
	if err := os.WriteFile(sentinel, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("sync failed")
	failDirectory := func(f *os.File) error {
		info, err := f.Stat()
		if err != nil || !info.IsDir() {
			return errors.Join(err, f.Sync())
		}
		link := filepath.Join(local, "link")
		if err := errors.Join(os.Remove(link), os.Symlink(filepath.Join(elsewhere, "sub"), link)); err != nil {
			t.Fatal(err)
		}
		return injected
	}
	again := local + "/link/../again"
	if err := writeNewDurable(again, []byte("signed"), 0o600, failDirectory); !errors.Is(err, injected) {
		t.Fatalf("failed directory sync: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(other, "again")); !os.IsNotExist(err) {
		t.Fatalf("unsynced entry survived: %v", err)
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "kept" {
		t.Fatalf("cleanup followed the redirected path: %q, %v", got, err)
	}
}
