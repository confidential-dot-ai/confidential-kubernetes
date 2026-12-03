package talaunch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/initdata"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

// pinOf is the pin written beside the configuration in out.
func pinOf(t *testing.T, out string) refvalues.ReferenceValues {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(out, taconfig.PinFile))
	if err != nil {
		t.Fatal(err)
	}
	pin, err := refvalues.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

// emptyTDXNodeSet is the node set an offline cluster's replica set starts with.
const emptyTDXNodeSet = `{"schema_version":"1","tee":"tdx","measurements":[]}`

// tdxInputs are the flags of a cluster on TDX, the platform of an offline
// cluster: a Trust Authority replica set that starts with no worker.
func tdxInputs(t *testing.T, out string) []string {
	t.Helper()
	register := strings.Repeat("ab", refvalues.DigestSize)
	manifest := fmt.Sprintf(`{"version":3,"build":{"platform":"tdx"},"tdx":{"mrtd":%q,"rtmr1":%q,"rtmr2":%q}}`, register, register, register)
	return append(clusterInputs(t, out),
		"--image-manifest", writeInput(t, "tdx-manifest.json", manifest),
		"--platform", "tdx",
		"--node-pins", writeInput(t, "tdx-nodes.json", emptyTDXNodeSet),
		"--ha-endpoint", "ta.example.com:8443",
	)
}

// generationFileOf is a generation file of size bytes or up to three fewer,
// padded by the body of an NVIDIA RIM.
func generationFileOf(t *testing.T, size int) string {
	t.Helper()
	g, err := generation.Parse([]byte(testutil.GenerationFile))
	if err != nil {
		t.Fatal(err)
	}
	g.Objects = append(g.Objects, generation.Object{
		URL:  "https://rim.attestation.nvidia.com/v1/rim/NV_GPU_CC_DRIVER_GB100_595.71.05",
		Body: []byte{},
	})
	unpadded, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	g.Objects[len(g.Objects)-1].Body = make([]byte, (size-len(unpadded))/4*3)
	file, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return string(file)
}

func TestNewCarriesTheGenerationInTheLaunchFileAndItsPin(t *testing.T) {
	out := filepath.Join(t.TempDir(), "ta")
	args := append(tdxInputs(t, out), "--collateral", writeInput(t, "generation.json", testutil.GenerationFile))
	if err := run(t, args...); err != nil {
		t.Fatal(err)
	}
	carried, err := initdata.LaunchGeneration(pinnedConfiguration(t, out))
	if err != nil {
		t.Fatal(err)
	}
	if string(carried) != testutil.GenerationFile {
		t.Fatalf("the launch file carries %q, want the generation file byte for byte", carried)
	}
	pinned, err := cmdsutil.ClusterGeneration(pinOf(t, out), "")
	if err != nil {
		t.Fatal(err)
	}
	if string(pinned) != testutil.GenerationFile {
		t.Fatalf("a command given the pin verifies with %q, want the generation file", pinned)
	}
}

// emptySNPNodeSet is the node set an offline SEV-SNP cluster's replica set starts with.
const emptySNPNodeSet = `{"schema_version":"1","tee":"sev-snp","measurements":[]}`

// snpOfflineInputs are the flags of a Trust Authority replica set on SEV-SNP
// that starts with no worker, offline on the AMD generation at generationPath.
func snpOfflineInputs(t *testing.T, out, generationPath string) []string {
	t.Helper()
	return append(inputs(t, out),
		"--node-pins", writeInput(t, "snp-nodes.json", emptySNPNodeSet),
		"--ha-endpoint", "ta.example.com:8443",
		"--collateral", generationPath,
	)
}

// amdGeneration is testdata/amd-generation.json: one Genoa chip's VCEKs at two
// TCBs and the Genoa CRL, as AMD signed them, prepared on 2026-10-15.
func amdGeneration(t *testing.T) []byte {
	t.Helper()
	file, err := os.ReadFile("testdata/amd-generation.json")
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func TestNewCarriesAnAMDGenerationOnSEVSNP(t *testing.T) {
	out := filepath.Join(t.TempDir(), "ta")
	if err := run(t, snpOfflineInputs(t, out, writeInput(t, "generation.json", string(amdGeneration(t))))...); err != nil {
		t.Fatal(err)
	}
	carried, err := initdata.LaunchGeneration(pinnedConfiguration(t, out))
	if err != nil {
		t.Fatal(err)
	}
	if string(carried) != string(amdGeneration(t)) {
		t.Fatal("the launch file does not carry the AMD generation byte for byte")
	}
}

func TestNewRefusesAnAMDGenerationWhoseObjectsDoNotCheck(t *testing.T) {
	var g generation.Generation
	if err := json.Unmarshal(amdGeneration(t), &g); err != nil {
		t.Fatal(err)
	}
	vcek := g.Objects[0].Body
	vcek[len(vcek)-1] ^= 0x01
	corrupted, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "ta")
	err = run(t, snpOfflineInputs(t, out, writeInput(t, "generation.json", string(corrupted)))...)
	if err == nil || !strings.Contains(err.Error(), "--collateral") {
		t.Fatalf("%v, want a refusal of --collateral", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatalf("a refused generation left %s behind: %v", out, statErr)
	}
}

func TestNewWithoutCollateralWritesAConnectedClustersLaunchFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "ta")
	if err := run(t, tdxInputs(t, out)...); err != nil {
		t.Fatal(err)
	}
	carried, err := initdata.LaunchGeneration(pinnedConfiguration(t, out))
	if err != nil {
		t.Fatal(err)
	}
	if carried != nil {
		t.Fatalf("the launch file carries %q, want no generation", carried)
	}
}

func TestNewRefusesACollateralThatMakesNoOfflineCluster(t *testing.T) {
	generationFile := writeInput(t, "generation.json", testutil.GenerationFile)
	for name, tc := range map[string]struct {
		args    []string
		refusal string
	}{
		"an empty flag value": {
			args:    append(tdxInputs(t, "unused"), "--collateral="),
			refusal: "--collateral requires a generation file",
		},
		"a file that does not exist": {
			args:    append(tdxInputs(t, "unused"), "--collateral", filepath.Join(t.TempDir(), "missing.json")),
			refusal: "--collateral",
		},
		"a file that is not a generation": {
			args:    append(tdxInputs(t, "unused"), "--collateral", writeInput(t, "not-a-generation.json", "{}")),
			refusal: "collateral",
		},
		"a Trust Authority on SEV-SNP": {
			args:    append(inputs(t, "unused"), "--node-pins", writeInput(t, "tdx-nodes.json", emptyTDXNodeSet), "--ha-endpoint", "ta.example.com:8443", "--collateral", generationFile),
			refusal: "an offline cluster runs on tdx only, not on sev-snp",
		},
		"a generation that takes the launch file over its cap": {
			args:    append(tdxInputs(t, "unused"), "--collateral", writeInput(t, "large.json", generationFileOf(t, initdata.MaxSize-256))),
			refusal: fmt.Sprintf("over the %d", initdata.MaxSize),
		},
	} {
		err := run(t, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.refusal) {
			t.Errorf("%s: %v, want a refusal naming %q", name, err, tc.refusal)
		}
	}
}
