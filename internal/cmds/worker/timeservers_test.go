package worker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/timeserver"
)

func TestDocumentRefusesAnInvalidTimeServer(t *testing.T) {
	doc := testDocument(t)
	doc.TimeServers = []string{"127.0.0.1"}
	if _, err := Parse(marshalDocument(t, doc)); err == nil || !strings.Contains(err.Error(), "timeServers") {
		t.Fatalf("Parse = %v, want a timeServers refusal", err)
	}
}

func TestStageWritesTheDocumentsTimeServers(t *testing.T) {
	doc := testDocument(t)
	doc.TimeServers = []string{"10.0.0.10"}
	data := marshalDocument(t, doc)
	root := workerRoot(t)
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(root, timeserver.TimesyncdDropIn)
	if got, err := os.ReadFile(dropIn); err != nil || string(got) != "[Time]\nNTP=10.0.0.10\n" {
		t.Fatalf("timesyncd drop-in = %q, %v", got, err)
	}

	// A document without servers leaves none from an earlier boot.
	doc.TimeServers = nil
	data = marshalDocument(t, doc)
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
		t.Fatalf("a stale drop-in survived a document without servers: %v", err)
	}
}

// A failed stage leaves no drop-in pointing the clock at the refused
// document's servers.
func TestStageRemovesTimeServersWhenTheDocumentIsRefused(t *testing.T) {
	doc := testDocument(t)
	doc.TimeServers = []string{"10.0.0.10"}
	data := marshalDocument(t, doc)
	root := workerRoot(t)
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
		t.Fatal(err)
	}
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, []byte("another document"))); err == nil {
		t.Fatal("stage accepted a document the launch did not bind")
	}
	if _, err := os.Stat(filepath.Join(root, timeserver.TimesyncdDropIn)); !os.IsNotExist(err) {
		t.Fatalf("a refused document left the drop-in: %v", err)
	}
}
