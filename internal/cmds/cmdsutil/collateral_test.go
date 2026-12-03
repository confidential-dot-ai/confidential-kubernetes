package cmdsutil

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

const connectedLaunchFile = "schemaVersion: c8s-ta/v1"

func launchFileCarrying(generationFile string) string {
	return connectedLaunchFile + "\ncollateral: " + strconv.Quote(generationFile)
}

func pinsBinding(launchFiles ...string) refvalues.ReferenceValues {
	pins := refvalues.ReferenceValues{Family: teetypes.FamilyTDX}
	for i, launchFile := range launchFiles {
		pins.Images = append(pins.Images, remote.ImagePin{Name: "image-" + strconv.Itoa(i), LaunchFile: []byte(launchFile)})
	}
	return pins
}

// generationFileAt writes generationFile to a new file and returns its path.
func generationFileAt(t *testing.T, generationFile string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "generation.json")
	if err := os.WriteFile(path, []byte(generationFile), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClusterGeneration(t *testing.T) {
	offline := launchFileCarrying(testutil.GenerationFile)
	router := pinsBinding("")
	for name, tc := range map[string]struct {
		pins           refvalues.ReferenceValues
		collateralFile string
		want           string
		refusal        string
	}{
		"a router's pins, which bind no launch file": {
			pins: router,
		},
		"a router's pins and --collateral": {
			pins:           router,
			collateralFile: generationFileAt(t, testutil.GenerationFile),
			want:           testutil.GenerationFile,
		},
		"a router's pins and a --collateral file that is not a generation": {
			pins:           router,
			collateralFile: generationFileAt(t, ""),
			refusal:        "--collateral",
		},
		"a router's pins and a --collateral file that does not exist": {
			pins:           router,
			collateralFile: filepath.Join(t.TempDir(), "missing.json"),
			refusal:        "--collateral",
		},
		"a connected Trust Authority": {
			pins: pinsBinding(connectedLaunchFile),
		},
		"a connected Trust Authority and --collateral": {
			pins:           pinsBinding(connectedLaunchFile),
			collateralFile: generationFileAt(t, testutil.GenerationFile),
			refusal:        "does not carry",
		},
		"an offline Trust Authority, two images": {
			pins: pinsBinding(offline, offline),
			want: testutil.GenerationFile,
		},
		"an offline Trust Authority and its own generation as --collateral": {
			pins:           pinsBinding(offline),
			collateralFile: generationFileAt(t, testutil.GenerationFile),
			want:           testutil.GenerationFile,
		},
		"an offline Trust Authority and a later generation as --collateral": {
			pins:           pinsBinding(offline),
			collateralFile: generationFileAt(t, testutil.LaterGenerationFile),
			refusal:        "does not carry",
		},
		"an offline Trust Authority beside a router and another guest's launch file": {
			pins: pinsBinding("", "any bytes: [", offline),
			want: testutil.GenerationFile,
		},
		"Trust Authorities on two generations": {
			pins:    pinsBinding(offline, launchFileCarrying(testutil.LaterGenerationFile)),
			refusal: `entry "image-1": its launch file does not carry the generation that entry "image-0" carries`,
		},
		"an offline Trust Authority after a connected one": {
			pins:    pinsBinding(connectedLaunchFile, offline),
			refusal: "does not carry the generation",
		},
		"a connected Trust Authority after an offline one": {
			pins:    pinsBinding(offline, connectedLaunchFile),
			refusal: "does not carry the generation",
		},
		"a Trust Authority whose collateral is not a generation": {
			pins:    pinsBinding(launchFileCarrying("{}")),
			refusal: "not a generation file",
		},
	} {
		got, err := ClusterGeneration(tc.pins, tc.collateralFile)
		if tc.refusal != "" {
			if err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("%s: ClusterGeneration = %v, want a refusal naming %q", name, err, tc.refusal)
			}
			continue
		}
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: ClusterGeneration = %q, %v; want %q", name, got, err, tc.want)
		}
	}
}

func TestCollateralFlagRefusesAnEmptyValue(t *testing.T) {
	var path string
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	BindCollateral(flags, &path)
	if err := flags.Parse([]string{"--collateral="}); err == nil {
		t.Fatal("an explicitly empty generation file must not select a connected cluster")
	}
}
