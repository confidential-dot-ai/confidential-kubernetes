package ta

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/initdata"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

// launchFileOnDisk writes launchFile as the initrd stages it and returns its path.
func launchFileOnDisk(t *testing.T, launchFile []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "launch-file")
	if err := os.WriteFile(path, launchFile, 0o400); err != nil {
		t.Fatal(err)
	}
	return path
}

func connectedLaunchFile(t *testing.T) []byte {
	t.Helper()
	return measuredDocument(t, cluster{operatorPEM: operatorKeysPEM(t), workloads: map[string]string{"attestation-api": digestA}})
}

func TestStageGenerationWritesTheGenerationAnOfflineLaunchFileCarries(t *testing.T) {
	offline := carryingAGeneration(connectedLaunchFile(t))
	generationPath := filepath.Join(t.TempDir(), "generation.json")
	if err := stageGeneration(launchFileOnDisk(t, offline), generationPath); err != nil {
		t.Fatal(err)
	}
	staged, err := os.ReadFile(generationPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(staged) != testutil.GenerationFile {
		t.Fatalf("staged %q, want the launch file's generation", staged)
	}
}

func TestStageGenerationWritesNothingForAConnectedLaunchFile(t *testing.T) {
	generationPath := filepath.Join(t.TempDir(), "generation.json")
	if err := stageGeneration(launchFileOnDisk(t, connectedLaunchFile(t)), generationPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(generationPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a connected launch file staged a generation: %v", err)
	}
}

func TestStageGenerationRefusesAMissingLaunchFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "launch-file")
	err := stageGeneration(missing, filepath.Join(t.TempDir(), "generation.json"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing launch file: %v", err)
	}
}

func TestStageGenerationRefusesALaunchFileOverTheCap(t *testing.T) {
	oversized := launchFileOnDisk(t, []byte(strings.Repeat("#", initdata.MaxSize+1)))
	err := stageGeneration(oversized, filepath.Join(t.TempDir(), "generation.json"))
	if !errors.Is(err, readutil.ErrTooLarge) {
		t.Fatalf("a launch file over the cap: %v", err)
	}
}

func TestTheTrustAuthorityOffersStageGeneration(t *testing.T) {
	found, _, err := NewCmd().Find([]string{"stage-generation"})
	if err != nil || found.Name() != "stage-generation" {
		t.Fatalf("c8s ta stage-generation resolves to %q: %v", found.Name(), err)
	}
}
