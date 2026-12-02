package launchbinding

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

// verifierGenerationPath is where a test's attestation-api would load its generation.
func verifierGenerationPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "attestation-api", "generation.json")
}

func TestStageVerifierGenerationWritesTheLaunchFilesGeneration(t *testing.T) {
	path := verifierGenerationPath(t)
	if err := StageVerifierGeneration(offlineLaunchFile, path); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(written) != testutil.GenerationFile {
		t.Fatalf("staged %q, want the launch file's generation byte for byte", written)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o444 {
		t.Fatalf("staged with mode %o, want a file nothing writes again", info.Mode().Perm())
	}
}

func TestStageVerifierGenerationWritesNothingForAConnectedCluster(t *testing.T) {
	path := verifierGenerationPath(t)
	if err := StageVerifierGeneration(connectedLaunchFile, path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a connected launch file left %s: %v", filepath.Dir(path), err)
	}
}

func TestStageVerifierGenerationNeverReplacesAStagedGeneration(t *testing.T) {
	path := verifierGenerationPath(t)
	if err := StageVerifierGeneration(offlineLaunchFile, path); err != nil {
		t.Fatal(err)
	}
	later := []byte("schemaVersion: c8s-ta/v1\ncollateral: |\n  " + testutil.LaterGenerationFile)
	if err := StageVerifierGeneration(later, path); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("another generation over a staged one: %v, want a refusal", err)
	}
	kept, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(kept) != testutil.GenerationFile {
		t.Fatalf("the staged generation is now %q", kept)
	}
}

func TestStageVerifierGenerationRefusesACollateralThatIsNotAGeneration(t *testing.T) {
	path := verifierGenerationPath(t)
	notAGeneration := []byte("schemaVersion: c8s-ta/v1\ncollateral: '{}'\n")
	if err := StageVerifierGeneration(notAGeneration, path); err == nil {
		t.Fatal("a collateral that is not a generation was staged")
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused launch file left %s: %v", path, err)
	}
}
