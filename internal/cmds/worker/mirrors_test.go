package worker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDocumentRegistryMirrors(t *testing.T) {
	valid := []RegistryMirror{
		{Registry: "ghcr.io", Endpoint: "http://10.0.0.10:5000/v2/ghcr.io"},
		{Registry: "registry.example:5443", Endpoint: "https://mirror.example:443"},
	}
	doc := testDocument(t)
	doc.RegistryMirrors = valid
	if _, err := Parse(marshalDocument(t, doc)); err != nil {
		t.Fatalf("valid mirrors refused: %v", err)
	}

	tooMany := make([]RegistryMirror, maxRegistryMirrors+1)
	for i := range tooMany {
		tooMany[i] = RegistryMirror{Registry: "r" + strings.Repeat("x", i) + ".example", Endpoint: "http://10.0.0.10:5000"}
	}
	for name, mirrors := range map[string][]RegistryMirror{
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
		doc := testDocument(t)
		doc.RegistryMirrors = mirrors
		if _, err := Parse(marshalDocument(t, doc)); err == nil {
			t.Errorf("%s: accepted %+v", name, mirrors)
		}
	}
}

func TestStageWritesRegistryMirrors(t *testing.T) {
	doc := testDocument(t)
	doc.RegistryMirrors = []RegistryMirror{
		{Registry: "ghcr.io", Endpoint: "http://10.0.0.10:5000/v2/ghcr.io"},
		{Registry: "docker.io", Endpoint: "http://10.0.0.10:5000"},
	}
	data := marshalDocument(t, doc)
	root := workerRoot(t)
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
		t.Fatal(err)
	}
	for registry, want := range map[string]string{
		"ghcr.io":   "[host.\"http://10.0.0.10:5000/v2/ghcr.io\"]\n  capabilities = [\"pull\", \"resolve\"]\n  override_path = true\n",
		"docker.io": "[host.\"http://10.0.0.10:5000\"]\n  capabilities = [\"pull\", \"resolve\"]\n",
	} {
		got, err := os.ReadFile(filepath.Join(root, registryMirrorDir, registry, "hosts.toml"))
		if err != nil || string(got) != want {
			t.Errorf("%s hosts.toml = %q, %v; want %q", registry, got, err, want)
		}
	}

	// A document without mirrors leaves none from an earlier boot.
	doc.RegistryMirrors = nil
	data = marshalDocument(t, doc)
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, registryMirrorDir)); !os.IsNotExist(err) {
		t.Errorf("stale mirrors survived a document without them: %v", err)
	}
}
