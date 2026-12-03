package worker

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/registrymirror"
)

func TestDocumentRefusesAnInvalidRegistryMirror(t *testing.T) {
	for _, endpoint := range []string{"ftp://10.0.0.10:5000", "http://10.0.0.10:5000"} {
		doc := testDocument(t)
		doc.RegistryMirrors = []registrymirror.Mirror{{Registry: "ghcr.io", Endpoint: endpoint}}
		if _, err := Parse(marshalDocument(t, doc)); err == nil {
			t.Fatalf("a document with mirror %s was accepted", endpoint)
		}
	}
}

func TestStageWritesTheDocumentsRegistryMirrors(t *testing.T) {
	doc := testDocument(t)
	doc.RegistryMirrors = []registrymirror.Mirror{{
		Registry:      "ghcr.io",
		Endpoint:      "https://10.0.0.10:5000/v2/ghcr.io",
		CACertificate: doc.Kubernetes.CACertificate,
	}}
	data := marshalDocument(t, doc)
	root := workerRoot(t)
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, registrymirror.Dir, "ghcr.io")
	if _, err := os.Stat(filepath.Join(dir, "hosts.toml")); err != nil {
		t.Fatalf("stage wrote no ghcr.io mirror: %v", err)
	}
	if ca, err := os.ReadFile(filepath.Join(dir, "ca.crt")); err != nil || string(ca) != doc.Kubernetes.CACertificate {
		t.Fatalf("stage wrote CA %q, %v; want the document's", ca, err)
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
