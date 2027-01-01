package launchfiles

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

// Bump: re-copy test-vectors/launch-files.json from the spec repo at a new commit, then update specCommit and specVectorsSHA256.
const (
	specCommit        = "0c56475593261e5c5c97decb8aa2ac47d0c2f415"
	specVectorsSHA256 = "08d66a1970844529f1ba7e89d367ff0d60d15a684c3732600c37538db0349ced"
)

type vectorCase struct {
	Name  string `json:"name"`
	Input struct {
		Role      string         `json:"role"`
		FileSizes map[string]int `json:"files"`
	} `json:"input"`
	Expected struct {
		Accepted bool `json:"accepted"`
	} `json:"expected"`
}

func TestCheckMatchesSpecVectors(t *testing.T) {
	for _, vc := range readSpecVectors(t) {
		t.Run(vc.Name, func(t *testing.T) {
			accepted := Check(vc.Input.Role, zeroFilledFiles(vc.Input.FileSizes)) == nil
			if accepted != vc.Expected.Accepted {
				t.Errorf("accepted = %v, want %v", accepted, vc.Expected.Accepted)
			}
		})
	}
}

func readSpecVectors(t *testing.T) []vectorCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "launch-files.json"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != specVectorsSHA256 {
		t.Fatalf("testdata/launch-files.json is not the copy from spec commit %s", specCommit)
	}
	var vectors struct {
		Cases []vectorCase `json:"cases"`
	}
	if err := strictjson.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("decode testdata/launch-files.json: %v", err)
	}
	if len(vectors.Cases) == 0 {
		t.Fatal("testdata/launch-files.json has no cases")
	}
	return vectors.Cases
}

func zeroFilledFiles(sizes map[string]int) map[string][]byte {
	files := map[string][]byte{}
	for name, size := range sizes {
		files[name] = make([]byte, size)
	}
	return files
}

func TestCheckRejectsUnknownRoleEvenWithNoFilesToReject(t *testing.T) {
	if err := Check("boot-ta", map[string][]byte{}); err == nil {
		t.Error("Check accepted an unknown role")
	}
}

func TestCheckRejectsEmptyUnlistedFile(t *testing.T) {
	files := withFile(allRequiredFiles(), "pubkey", []byte{})
	if err := Check(Worker, files); err == nil {
		t.Error("Check accepted an empty file the worker does not accept")
	}
}

func allRequiredFiles() map[string][]byte {
	return map[string][]byte{
		"trust-anchor.json":  []byte("anchor"),
		"bootstrap.yaml":     []byte("bootstrap"),
		"bootstrap.yaml.sig": []byte("signature"),
	}
}

func withFile(files map[string][]byte, name string, data []byte) map[string][]byte {
	files[name] = data
	return files
}

func TestWriteCreatesExactlyTheCheckedFiles(t *testing.T) {
	tests := map[string]struct {
		role  string
		files map[string][]byte
	}{
		"ta":                   {TA, withFile(allRequiredFiles(), "etcd.yaml", []byte("etcd"))},
		"worker":               {Worker, withFile(allRequiredFiles(), "bootstrap-token", []byte("token"))},
		"ta required only":     {TA, allRequiredFiles()},
		"worker required only": {Worker, allRequiredFiles()},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "launch")
			if err := Write(dir, tt.role, tt.files); err != nil {
				t.Fatal(err)
			}
			requireMode(t, dir, fs.ModeDir|0o700)
			if written := readOwnerOnlyFiles(t, dir); !maps.EqualFunc(written, tt.files, bytes.Equal) {
				t.Errorf("written files differ from the launch files given")
			}
		})
	}
}

// readOwnerOnlyFiles reads every file in dir, failing unless each has mode 0600.
func readOwnerOnlyFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		requireMode(t, path, 0o600)
		if files[entry.Name()], err = os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func requireMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != want {
		t.Errorf("%s mode = %v, want %v", path, info.Mode(), want)
	}
}

func TestWriteCreatesNothingForARejectedSet(t *testing.T) {
	tests := map[string]struct {
		role  string
		files map[string][]byte
	}{
		"unlisted name":         {TA, withFile(allRequiredFiles(), "pubkey", []byte("key"))},
		"other role's optional": {TA, withFile(allRequiredFiles(), "bootstrap-token", []byte("token"))},
		"over maximum":          {Worker, withFile(allRequiredFiles(), "bootstrap.yaml.sig", make([]byte, 4*kibibyte+1))},
		"required missing":      {Worker, withoutFile(allRequiredFiles(), "trust-anchor.json")},
		"unknown role":          {"boot-ta", allRequiredFiles()},
		"path outside dir":      {TA, withFile(allRequiredFiles(), "../trust-anchor.json", []byte("anchor"))},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "launch")
			if err := Write(dir, tt.role, tt.files); err == nil {
				t.Fatal("Write accepted a set Check rejects")
			}
			requireNoEntries(t, parent)
		})
	}
}

func withoutFile(files map[string][]byte, name string) map[string][]byte {
	delete(files, name)
	return files
}

func requireNoEntries(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("Write left %d entries in %s", len(entries), dir)
	}
}

func TestWriteRefusesAnExistingDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := Write(dir, Worker, allRequiredFiles()); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("Write into an existing directory: err = %v, want fs.ErrExist", err)
	}
	requireNoEntries(t, dir)
}
