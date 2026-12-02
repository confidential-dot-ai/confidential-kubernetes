package worker

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/registrymirror"
)

func TestDocumentRefusesAnInvalidRegistryMirror(t *testing.T) {
	doc := testDocument(t)
	doc.RegistryMirrors = []registrymirror.Mirror{{Registry: "ghcr.io", Endpoint: "ftp://10.0.0.10:5000"}}
	if _, err := Parse(marshalDocument(t, doc)); err == nil {
		t.Fatal("a document with an ftp mirror was accepted")
	}
}

func TestStageWritesTheDocumentsRegistryMirrors(t *testing.T) {
	doc := testDocument(t)
	doc.RegistryMirrors = []registrymirror.Mirror{{Registry: "ghcr.io", Endpoint: "http://10.0.0.10:5000/v2/ghcr.io"}}
	data := marshalDocument(t, doc)
	root := workerRoot(t)
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
		t.Fatal(err)
	}
	hosts := filepath.Join(root, registrymirror.Dir, "ghcr.io", "hosts.toml")
	if _, err := os.Stat(hosts); err != nil {
		t.Fatalf("stage wrote no ghcr.io mirror: %v", err)
	}

	// A document without mirrors leaves none from an earlier boot.
	doc.RegistryMirrors = nil
	data = marshalDocument(t, doc)
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, registrymirror.Dir)); !os.IsNotExist(err) {
		t.Errorf("stale mirrors survived a document without them: %v", err)
	}
}
