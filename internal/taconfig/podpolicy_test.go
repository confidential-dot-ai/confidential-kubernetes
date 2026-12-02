package taconfig

import (
	"bytes"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/initdata"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

func testPodPolicy(t *testing.T, anchor string) []byte {
	t.Helper()
	document, err := refvalues.Format(refvalues.ReferenceValues{
		Family: teetypes.FamilyTDX,
		Images: []remote.ImagePin{{
			Name: "pod", Digest: bytes.Repeat([]byte{0x21}, refvalues.DigestSize),
			Registers: map[int][]byte{1: bytes.Repeat([]byte{0x22}, refvalues.DigestSize), 2: bytes.Repeat([]byte{0x23}, refvalues.DigestSize)},
			Anchor:    []byte(anchor),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func offlineClusterInputs(t *testing.T) Inputs {
	t.Helper()
	_, operator := testKey(t)
	_, node := testKey(t)
	doc := offlineDocumentFor(t, operator, node)
	return Inputs{
		ClusterID:     doc.ClusterID,
		OperatorKeys:  doc.OperatorKeys,
		ComponentSeed: []byte(testWorkloads),
		Nodes:         doc.Nodes,
		NodeCIDRs:     doc.NodeCIDRs,
		ClusterCIDRs:  []string{"10.42.0.0/16", "10.43.0.0/16"},
		Generation:    doc.Generation,
		ManifestPath:  tdxManifest(t),
		Family:        teetypes.FamilyTDX,
	}
}

func TestBuildCarriesAGenerationIntoTheLaunchFile(t *testing.T) {
	launchFile, _, err := Build(offlineClusterInputs(t))
	if err != nil {
		t.Fatal(err)
	}
	if carried, err := initdata.LaunchGeneration(launchFile); err != nil || string(carried) != testutil.GenerationFile {
		t.Fatalf("an offline TDX cluster's launch file carries %q, %v", carried, err)
	}
}

func TestBuildRefusesAnOfflineClusterOnSEVSNP(t *testing.T) {
	onSEVSNP := offlineClusterInputs(t)
	onSEVSNP.ManifestPath = snpManifest(t)
	onSEVSNP.Family = teetypes.FamilySNP
	onSEVSNP.VCPUs = []int{2}
	if _, _, err := Build(onSEVSNP); err == nil || !strings.Contains(err.Error(), "offline cluster") {
		t.Fatalf("Build on SEV-SNP = %v, want a refusal of an offline cluster", err)
	}
}

// podImagePolicy rides the measured configuration the Trust Authority pin
// binds, separate from node pins; its absence disables the profile.
func TestPodPolicyIsSeparateAndBoundByTheTALaunch(t *testing.T) {
	_, operator := testKey(t)
	_, node := testKey(t)
	_, pod := testKey(t)
	doc := testDocumentFor(t, operator, node)
	podPolicy := testPodPolicy(t, pod)
	input := Inputs{
		ClusterID: doc.ClusterID, OperatorKeys: doc.OperatorKeys,
		ComponentSeed: []byte(testWorkloads), Nodes: doc.Nodes, PodImagePolicy: podPolicy,
		NodeCIDRs: doc.NodeCIDRs, ClusterCIDRs: []string{"10.42.0.0/16", "10.43.0.0/16"},
		ManifestPath: tdxManifest(t), Family: teetypes.FamilyTDX,
	}
	configuration, pin, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.PodImages) != 1 || !bytes.Equal(parsed.PodImages[0].Anchor, []byte(pod)) {
		t.Fatal("measured configuration lost the separate Pod launch authority")
	}
	if len(parsed.Nodes.Images) != 1 || !bytes.Equal(parsed.Nodes.Images[0].Anchor, []byte(node)) {
		t.Fatal("Pod authority leaked into node image pins")
	}
	bound := parsePin(t, pin)
	if len(bound.Images) != 1 || !bytes.Equal(bound.Images[0].LaunchFile, configuration) {
		t.Fatal("Trust Authority pin does not bind the complete configuration including Pod policy")
	}
	input.PodImagePolicy = nil
	disabled, _, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(bound.Images[0].LaunchFile, disabled) {
		t.Fatal("removing Pod authority did not change the bound launch file")
	}
	parsed, err = Parse(disabled)
	if err != nil || len(parsed.PodImages) != 0 {
		t.Fatalf("absent Pod policy did not disable issuance: %v", err)
	}
}

// Pod launch keys differ from node and operator keys as parsed
// keys, and the policy must be a complete TDX document.
func TestMeasuredPodPolicyRejectsMalformedAndSharedAuthorities(t *testing.T) {
	_, operator := testKey(t)
	_, node := testKey(t)
	_, pod := testKey(t)
	for _, tc := range []struct {
		name    string
		policy  []byte
		allowed bool
	}{
		{"disabled", nil, true},
		{"separate launch key", testPodPolicy(t, pod), true},
		{"equivalent node key", testPodPolicy(t, " \n"+node+"\n\t"), false},
		{"operator key", testPodPolicy(t, operator), false},
		{"null", []byte("null"), false},
		{"node policy", []byte(testNodePins(t, node)), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := testDocument(t, operator, node)
			doc.PodImagePolicy = string(tc.policy)
			_, err := Parse(render(t, doc))
			if (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v, error=%v", tc.allowed, err)
			}
			if err != nil && !strings.Contains(err.Error(), "podImagePolicy") {
				t.Fatalf("unexpected refusal: %v", err)
			}
			generated := testDocumentFor(t, operator, node)
			generated.PodImagePolicy = tc.policy
			if _, err := Format(generated); (err == nil) != tc.allowed {
				t.Fatalf("generator allowed=%v, error=%v", tc.allowed, err)
			}
		})
	}
}
