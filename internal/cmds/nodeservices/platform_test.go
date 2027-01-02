package nodeservices

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// stagedPlatform is the platform key of the floor Prepare staged under root.
func stagedPlatform(t *testing.T, root string) any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, floorConfigPath))
	if err != nil {
		t.Fatal(err)
	}
	var staged map[string]any
	if err := yaml.Unmarshal(data, &staged); err != nil {
		t.Fatal(err)
	}
	return staged["platform"]
}

// neutralRoot is a platform-neutral node root: its baked floor has no platform.
func neutralRoot(t *testing.T) string {
	t.Helper()
	root := prepareRoot(t)
	writeInput(t, root, "/usr/lib/c8s/image-policy.yaml", []byte(strings.TrimPrefix(meshFloor, "platform: tdx\n")))
	return root
}

func TestPrepareSetsTheGivenPlatformInAFloorWithoutOne(t *testing.T) {
	root := neutralRoot(t)
	if has, err := FloorHasPlatform(root); err != nil || has {
		t.Fatalf("FloorHasPlatform = %v, %v; want a floor without a platform", has, err)
	}
	if err := Prepare(root, FloorInputs{TA: testTA(t), Platform: "snp"}); err != nil {
		t.Fatal(err)
	}
	if got := stagedPlatform(t, root); got != "snp" {
		t.Fatalf("staged platform = %v, want the given snp", got)
	}
}

func TestPrepareRefusesAFloorWithoutAPlatformWhenGivenNone(t *testing.T) {
	root := neutralRoot(t)
	err := Prepare(root, FloorInputs{TA: testTA(t)})
	if err == nil || !strings.Contains(err.Error(), "has no platform") {
		t.Fatalf("Prepare = %v, want a refusal of a floor with no platform", err)
	}
	for _, path := range []string{PublicDir, floorConfigPath} {
		if _, err := os.Stat(filepath.Join(root, path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s exists, want nothing staged: %v", path, err)
		}
	}
}

func TestPrepareKeepsTheBakedPlatform(t *testing.T) {
	root := prepareRoot(t)
	if has, err := FloorHasPlatform(root); err != nil || !has {
		t.Fatalf("FloorHasPlatform = %v, %v; want a floor with its platform", has, err)
	}
	if err := Prepare(root, FloorInputs{TA: testTA(t)}); err != nil {
		t.Fatal(err)
	}
	if got := stagedPlatform(t, root); got != "tdx" {
		t.Fatalf("staged platform = %v, want the baked tdx", got)
	}
}

func TestPrepareRefusesAPlatformForAFloorWithOne(t *testing.T) {
	err := Prepare(prepareRoot(t), FloorInputs{TA: testTA(t), Platform: "snp"})
	if err == nil || !strings.Contains(err.Error(), "has its platform") {
		t.Fatalf("Prepare = %v, want a refusal of a second platform", err)
	}
}
