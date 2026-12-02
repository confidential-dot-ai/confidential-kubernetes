package registrymirror

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	valid := []Mirror{
		{Registry: "ghcr.io", Endpoint: "http://10.0.0.10:5000/v2/ghcr.io"},
		{Registry: "registry.example:5443", Endpoint: "https://mirror.example:443"},
	}
	if err := Validate("registryMirrors", valid); err != nil {
		t.Fatalf("valid mirrors refused: %v", err)
	}

	tooMany := make([]Mirror, MaxMirrors+1)
	for i := range tooMany {
		tooMany[i] = Mirror{Registry: "r" + strings.Repeat("x", i) + ".example", Endpoint: "http://10.0.0.10:5000"}
	}
	for name, mirrors := range map[string][]Mirror{
		"scheme":          {{Registry: "ghcr.io", Endpoint: "ftp://10.0.0.10:5000"}},
		"no port":         {{Registry: "ghcr.io", Endpoint: "http://10.0.0.10"}},
		"userinfo":        {{Registry: "ghcr.io", Endpoint: "http://u:p@10.0.0.10:5000"}},
		"query":           {{Registry: "ghcr.io", Endpoint: "http://10.0.0.10:5000/v2?x=1"}},
		"path":            {{Registry: "ghcr.io", Endpoint: "http://10.0.0.10:5000/v2/\"x"}},
		"registry case":   {{Registry: "GHCR.io", Endpoint: "http://10.0.0.10:5000"}},
		"registry port":   {{Registry: "ghcr.io:0443", Endpoint: "http://10.0.0.10:5000"}},
		"duplicate":       {valid[0], valid[0]},
		"too many":        tooMany,
		"loopback mirror": {{Registry: "ghcr.io", Endpoint: "http://127.0.0.1:5000"}},
	} {
		if err := Validate("registryMirrors", mirrors); err == nil {
			t.Errorf("%s: accepted %+v", name, mirrors)
		}
	}
}

func TestWriteAndClear(t *testing.T) {
	root := t.TempDir()
	err := Write(root, []Mirror{
		{Registry: "ghcr.io", Endpoint: "http://10.0.0.10:5000/v2/ghcr.io"},
		{Registry: "docker.io", Endpoint: "http://10.0.0.10:5000"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for registry, want := range map[string]string{
		"ghcr.io":   "[host.\"http://10.0.0.10:5000/v2/ghcr.io\"]\n  capabilities = [\"pull\", \"resolve\"]\n  override_path = true\n",
		"docker.io": "[host.\"http://10.0.0.10:5000\"]\n  capabilities = [\"pull\", \"resolve\"]\n",
	} {
		got, err := os.ReadFile(filepath.Join(root, Dir, registry, "hosts.toml"))
		if err != nil || string(got) != want {
			t.Errorf("%s hosts.toml = %q, %v; want %q", registry, got, err, want)
		}
	}
	if err := Clear(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, Dir)); !os.IsNotExist(err) {
		t.Errorf("Clear left %s: %v", Dir, err)
	}
	if err := Clear(root); err != nil {
		t.Errorf("Clear without mirrors: %v", err)
	}
}
