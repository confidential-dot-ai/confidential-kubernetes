package worker

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

func TestStageGenerationWritesTheGenerationAnOfflineClustersPinCarries(t *testing.T) {
	generationPath := filepath.Join(t.TempDir(), "generation.json")
	if err := stageGeneration(stagedDocument(t, offlineWorkerDocumentBytes(t)), generationPath); err != nil {
		t.Fatal(err)
	}
	staged, err := os.ReadFile(generationPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(staged) != testutil.GenerationFile {
		t.Fatalf("staged %q, want the generation the document's pin carries", staged)
	}
}

func TestStageGenerationWritesNothingForAConnectedClustersDocument(t *testing.T) {
	generationPath := filepath.Join(t.TempDir(), "generation.json")
	if err := stageGeneration(stagedDocument(t, workerDocumentBytes(t)), generationPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(generationPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a connected cluster's document staged a generation: %v", err)
	}
}

func TestStageGenerationRefusesWhatIsNotAWorkerDocument(t *testing.T) {
	for name, documentPath := range map[string]string{
		"no document":             filepath.Join(t.TempDir(), "launch-file"),
		"a pod launch document":   stagedDocument(t, []byte("schemaVersion: c8s-pod/v1\n")),
		"a document over the cap": stagedDocument(t, make([]byte, MaxDocumentSize+1)),
	} {
		generationPath := filepath.Join(t.TempDir(), "generation.json")
		if err := stageGeneration(documentPath, generationPath); err == nil {
			t.Errorf("%s: staged without a refusal", name)
		}
		if _, err := os.Stat(generationPath); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: left %s: %v", name, generationPath, err)
		}
	}
}
