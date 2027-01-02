package releasemanifest

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/release"
)

const golden = `{"boot_refs":{"ta":{"sha256":"sha256:925ff934fdfffcb913a99789cd8fa4ced53ae626783ff099278a6b2d9e30b220","url":"https://releases.example/v1.2.3/boot-ta.json"},` +
	`"worker":{"sha256":"sha256:3e0cf02b111fb4d5ee02dadd16ab34bb52d347609c52c3fd662809327cbb581e","url":"https://releases.example/v1.2.3/boot-worker.json"}},` +
	`"component_set":{"sha256":"sha256:ac46fd24bd501fa7297f0a2945bcc7f5d655b9bcf8bfbf16718a9d25c0c2c018","url":"https://releases.example/v1.2.3/c8s-components.json"},` +
	`"rootfs":{"ta":{"verity_roothash":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},` +
	`"worker":{"verity_roothash":"sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}},` +
	`"schema":"c8s.release-manifest/v1",` +
	`"source":{"commit":"a9e78a581a9c9c05c7c30b7e4dcb8fd5cdccf8af","repo":"github.com/confidential-dot-ai/confidential-kubernetes"},` +
	`"version":"v1.2.3"}`

// validFlags returns the flags that render golden, with input files in a temporary directory.
func validFlags(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	return map[string]string{
		"version":                  "v1.2.3",
		"source-repo":              "github.com/confidential-dot-ai/confidential-kubernetes",
		"source-commit":            "a9e78a581a9c9c05c7c30b7e4dcb8fd5cdccf8af",
		"ta-boot-manifest":         writeFile(t, dir, "boot-ta.json", `{"name":"boot-ta"}`),
		"ta-boot-manifest-url":     "https://releases.example/v1.2.3/boot-ta.json",
		"worker-boot-manifest":     writeFile(t, dir, "boot-worker.json", `{"name":"boot-worker"}`),
		"worker-boot-manifest-url": "https://releases.example/v1.2.3/boot-worker.json",
		"ta-roothash":              writeFile(t, dir, "ta-roothash", strings.Repeat("0123456789abcdef", 4)+"\n"),
		"worker-roothash":          writeFile(t, dir, "worker-roothash", strings.Repeat("fedcba9876543210", 4)),
		"component-set":            writeFile(t, dir, "c8s-components.json", `{"components":[]}`),
		"component-set-url":        "https://releases.example/v1.2.3/c8s-components.json",
	}
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// execute runs the command in-process with flags and positional args, and returns its stdout.
func execute(flags map[string]string, args ...string) ([]byte, error) {
	for _, name := range slices.Sorted(maps.Keys(flags)) {
		args = append(args, "--"+name, flags[name])
	}
	var stdout bytes.Buffer
	cmd := NewCmd()
	cmd.SetArgs(args)
	cmd.SetOut(&stdout)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	return stdout.Bytes(), err
}

func TestRenderGolden(t *testing.T) {
	stdout, err := execute(validFlags(t))
	if err != nil || string(stdout) != golden {
		t.Fatalf("stdout differs from the golden manifest (%v):\n%s", err, stdout)
	}
	if err := jcs.RequireCanonical(stdout); err != nil {
		t.Fatal(err)
	}
	if _, err := release.ParseReleaseManifest(stdout); err != nil {
		t.Fatalf("the golden manifest does not parse: %v", err)
	}
}

func TestOutFileIsTheWorldReadableManifest(t *testing.T) {
	umask := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(umask) })
	flags := validFlags(t)
	flags["out"] = filepath.Join(t.TempDir(), "release-manifest.json")
	stdout, err := execute(flags)
	if err != nil || len(stdout) != 0 {
		t.Fatalf("--out run failed or wrote stdout (%v)", err)
	}
	written, err := os.ReadFile(flags["out"])
	if err != nil || string(written) != golden {
		t.Fatalf("--out does not hold exactly the golden manifest (%v)", err)
	}
	if info, err := os.Stat(flags["out"]); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("--out mode is not 0644 (%v)", err)
	}
}

type flagValue struct {
	flag  string
	value string
}

var refusedFlags = map[string]flagValue{
	"http boot manifest URL":      {"ta-boot-manifest-url", "http://releases.example/v1.2.3/boot-ta.json"},
	"39-hex commit":               {"source-commit", "a9e78a581a9c9c05c7c30b7e4dcb8fd5cdccf8a"},
	"version without v":           {"version", "1.2.3"},
	"pre-release version":         {"version", "v1.2.3-rc.1"},
	"version with build metadata": {"version", "v1.2.3+build"},
	"repo without owner":          {"source-repo", "github.com"},
	"invalid UTF-8 repo":          {"source-repo", "github.com/owner/\xff"},
	"missing boot manifest file":  {"worker-boot-manifest", "/nonexistent/boot-worker.json"},
	"manifest over 16 KiB":        {"component-set-url", "https://releases.example/" + strings.Repeat("a", 16<<10)},
}

func TestRefusedFlags(t *testing.T) {
	for name, tc := range refusedFlags {
		t.Run(name, func(t *testing.T) {
			flags := validFlags(t)
			flags[tc.flag] = tc.value
			requireRefused(t, flags, tc.value)
		})
	}
}

// refusedTARoothashes maps a case name to the content of a refused TA root hash file.
var refusedTARoothashes = map[string]string{
	"63 hex digits":       strings.Repeat("a", 63),
	"uppercase hex":       strings.Repeat("A", 64),
	"two trailing LFs":    strings.Repeat("a", 64) + "\n\n",
	"trailing CRLF":       strings.Repeat("a", 64) + "\r\n",
	"sha256: tagged text": "sha256:" + strings.Repeat("a", 64),
}

func TestRefusedRoothashFiles(t *testing.T) {
	for name, content := range refusedTARoothashes {
		t.Run(name, func(t *testing.T) {
			flags := validFlags(t)
			flags["ta-roothash"] = writeFile(t, t.TempDir(), "roothash", content)
			requireRefused(t, flags, content)
		})
	}
}

func TestMissingFlagIsNamed(t *testing.T) {
	for _, flag := range []string{"source-commit", "ta-boot-manifest-url"} {
		flags := validFlags(t)
		delete(flags, flag)
		if _, err := execute(flags); err == nil || !strings.Contains(err.Error(), flag) {
			t.Errorf("missing --%s: the error does not name it (%v)", flag, err)
		}
	}
}

func TestPositionalArgumentRefused(t *testing.T) {
	flags := validFlags(t)
	flags["out"] = filepath.Join(t.TempDir(), "release-manifest.json")
	stdout, err := execute(flags, "boot-ta.json")
	if err == nil {
		t.Fatal("command succeeded, want a refusal")
	}
	requireNothingWritten(t, stdout, flags["out"])
}

// requireRefused requires flags to be refused with an error that does not quote input, and to write nothing.
func requireRefused(t *testing.T, flags map[string]string, input string) {
	t.Helper()
	flags["out"] = filepath.Join(t.TempDir(), "release-manifest.json")
	stdout, err := execute(flags)
	if err == nil {
		t.Fatal("command succeeded, want a refusal")
	}
	if strings.Contains(err.Error(), input) {
		t.Fatal("error quotes its input")
	}
	requireNothingWritten(t, stdout, flags["out"])
}

func requireNothingWritten(t *testing.T, stdout []byte, out string) {
	t.Helper()
	if _, err := os.Stat(out); len(stdout) != 0 || !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused run wrote output")
	}
}
