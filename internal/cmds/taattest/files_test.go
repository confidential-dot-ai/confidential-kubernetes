package taattest

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

func TestLoadFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, data string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg := config{frontDoorModeFile: write("front-door-mode", "acme\n")}
	if err := loadFiles(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.frontDoorMode != types.FrontDoorModeACME {
		t.Fatalf("loaded front-door mode %q, want acme", cfg.frontDoorMode)
	}

	cfg = config{frontDoorMode: types.FrontDoorModeTA, frontDoorModeFile: write("mode", "ta")}
	if err := loadFiles(&cfg); err == nil {
		t.Fatal("--front-door-mode with --front-door-mode-file was accepted")
	}

	// The serving leaf follows the mode: nginx serves the ACME leaf in acme
	// mode and the mesh leaf otherwise.
	for mode, want := range map[string]string{"acme": "/etc/c8s-acme-tls/cert.pem", "ta": "/tls/cert.pem"} {
		cfg = config{
			frontDoorModeFile:   write("mode-"+mode, mode+"\n"),
			servingCertFile:     "/tls/cert.pem",
			acmeServingCertFile: "/etc/c8s-acme-tls/cert.pem",
		}
		if err := loadFiles(&cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.servingCertFile != want {
			t.Errorf("mode %s: serving cert = %q, want %q", mode, cfg.servingCertFile, want)
		}
	}
}

func TestLongKeepAliveFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "workloads")
	cfg := config{routing: routingConfig{longKeepAliveFile: path}}
	if err := loadFiles(&cfg); err == nil {
		t.Fatal("accepted a missing configured file")
	}
	for _, tc := range []struct {
		data    string
		want    []string
		invalid bool
	}{
		{data: "api\napi-blue\n", want: []string{"api", "api-blue"}},
		{data: ""},
		{data: "api*\n", invalid: true},
		{data: "api\napi\n", invalid: true},
	} {
		if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := loadFiles(&cfg); (err != nil) != tc.invalid {
			t.Fatalf("loadFiles(%q) error = %v", tc.data, err)
		}
		if got := cfg.routing.longKeepAliveWorkloads; !tc.invalid && !slices.Equal(got, tc.want) {
			t.Errorf("loadFiles(%q) = %v, want %v", tc.data, got, tc.want)
		}
	}
}
