package podlaunch

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/registrymirror"
)

// Stage writes the signed document's mirrors, and a restage under a document
// without them leaves none from the earlier boot.
func TestStageWritesTheDocumentsRegistryMirrors(t *testing.T) {
	doc, key, pub := testPodDocument(t, "tdx")
	doc.RegistryMirrors = []registrymirror.Mirror{{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000/v2/ghcr.io"}}
	testLoader(t, doc, pub)
	cfg := testConfig(t, doc, key)
	if err := Stage(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	requirePresent(t, filepath.Join(cfg.RootDir, registrymirror.Dir, "ghcr.io", "hosts.toml"))
	staged, err := LoadStaged(cfg.path(DefaultStagedPath))
	if err != nil {
		t.Fatal(err)
	}
	if len(staged.RegistryMirrors) != 1 || staged.RegistryMirrors[0] != doc.RegistryMirrors[0] {
		t.Fatalf("staged mirrors = %+v", staged.RegistryMirrors)
	}

	doc.RegistryMirrors = nil
	testLoader(t, doc, pub)
	restage := testConfig(t, doc, key)
	restage.RootDir = cfg.RootDir
	if err := Stage(context.Background(), restage); err != nil {
		t.Fatal(err)
	}
	requireAbsent(t, filepath.Join(cfg.RootDir, registrymirror.Dir))
}
