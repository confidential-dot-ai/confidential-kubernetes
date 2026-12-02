package taconfig

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/initdata"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

func testDocumentFor(t *testing.T, operatorPEM string, anchorPEM string) Document {
	t.Helper()
	workloads, err := allowlist.ParseJSON([]byte(testWorkloads))
	if err != nil {
		t.Fatal(err)
	}
	operatorKeys, err := operatorauth.ParseKeyBundle([]byte(operatorPEM))
	if err != nil {
		t.Fatal(err)
	}
	return Document{
		ClusterID:       "acme-prod",
		OperatorKeys:    operatorKeys,
		Workloads:       workloads,
		Nodes:           []byte(testNodePins(t, anchorPEM)),
		NodeCIDRs:       []string{"10.0.0.0/24"},
		LeafDNSNames:    []string{"ta.acme.example"},
		LeafDNSPatterns: []string{testServicePattern},
	}
}

// offlineDocumentFor is testDocumentFor for an offline cluster: its nodes on
// TDX, its launch file carrying a generation.
func offlineDocumentFor(t *testing.T, operatorPEM string, anchorPEM string) Document {
	t.Helper()
	document := testDocumentFor(t, operatorPEM, anchorPEM)
	document.Nodes = []byte(testNodePinsOn(t, teetypes.FamilyTDX, anchorPEM))
	document.Generation = []byte(testutil.GenerationFile)
	return document
}

func TestFormatWritesWhatTAParses(t *testing.T) {
	_, operatorPEM := testKey(t)
	_, anchorPEM := testKey(t)
	document := testDocumentFor(t, operatorPEM, anchorPEM)
	data, err := Format(document)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(data)
	if err != nil {
		t.Fatalf("Format wrote a config Parse refuses: %v", err)
	}
	if cfg.ClusterID != document.ClusterID {
		t.Fatalf("clusterID = %q", cfg.ClusterID)
	}
	if !bytes.Equal(cfg.OperatorKeys.PEM(), document.OperatorKeys.PEM()) {
		t.Fatal("operator key bundle is not the bytes written")
	}
	if _, ok := cfg.Workloads.Workloads["c8s-router"]; !ok {
		t.Fatalf("workloads = %v", cfg.Workloads.Workloads)
	}
	if len(cfg.Nodes.Images) != 1 || !bytes.Equal(cfg.Nodes.Images[0].Anchor, []byte(anchorPEM)) {
		t.Fatalf("node pins = %+v", cfg.Nodes)
	}
	if !cfg.NodeCIDRs.Contains("10.0.0.5") {
		t.Fatalf("node subnets = %v", cfg.NodeCIDRs)
	}
	if len(cfg.DNSSANPatterns) != 2 || !cfg.DNSSANPatterns[0].MatchString("mesh.c8s.svc") {
		t.Fatalf("DNS SAN rules = %v", cfg.DNSSANPatterns)
	}
}

// The writer states the schema version, so a caller cannot write a document
// under a version Trust Authority does not parse.
func TestFormatRefusesADocumentTAWouldRefuse(t *testing.T) {
	_, operatorPEM := testKey(t)
	_, anchorPEM := testKey(t)
	document := testDocumentFor(t, operatorPEM, anchorPEM)
	document.NodeCIDRs = []string{"0.0.0.0/0"}
	if _, err := Format(document); err == nil {
		t.Fatal("Format wrote a default route as a node subnet")
	}
}

func TestMergeWorkloadsKeepsComponentEntries(t *testing.T) {
	const tenant = `{"schema":"c8s.allowlist/v1","workloads":{"tenant-app":{"containers":[{"digest":"sha256:` +
		"2222222222222222222222222222222222222222222222222222222222222222" + `"}]}}}`
	merged, err := MergeWorkloads([]byte(testWorkloads), []byte(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := merged.Workloads["c8s-router"]; !ok {
		t.Fatalf("merged lost the component entries: %v", merged.Workloads)
	}
	if _, ok := merged.Workloads["tenant-app"]; !ok {
		t.Fatalf("merged lost the tenant entries: %v", merged.Workloads)
	}
	if _, err := MergeWorkloads([]byte(testWorkloads), []byte(testWorkloads)); err == nil {
		t.Fatal("a tenant document replaced a component entry")
	}
	if _, err := MergeWorkloads([]byte(testWorkloads), []byte{}); err == nil {
		t.Fatal("an empty tenant document parsed as no tenant workloads")
	}
}

func TestCheckNodeSubnetsRefusesClusterRanges(t *testing.T) {
	tests := []struct {
		name    string
		nodes   []string
		cluster []string
		refused bool
	}{
		{name: "disjoint", nodes: []string{"10.0.0.0/24"}, cluster: []string{"10.42.0.0/16", "10.43.0.0/16"}},
		{name: "node subnet holds the pod range", nodes: []string{"10.0.0.0/8"}, cluster: []string{"10.42.0.0/16"}, refused: true},
		{name: "node subnet inside the pod range", nodes: []string{"10.42.1.0/24"}, cluster: []string{"10.42.0.0/16"}, refused: true},
		{name: "node subnet is the service range", nodes: []string{"10.43.0.0/16"}, cluster: []string{"10.43.0.0/16"}, refused: true},
		{name: "malformed range", nodes: []string{"10.0.0.0/24"}, cluster: []string{"10.42.0.0"}, refused: true},
		{name: "no cluster range to check against", nodes: []string{"10.0.0.0/24"}, refused: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckNodeSubnets(tc.nodes, tc.cluster)
			if (err != nil) != tc.refused {
				t.Fatalf("got %v, want refused=%v", err, tc.refused)
			}
		})
	}
}

// The leaf DNS lists are optional: a Trust Authority that issues no literal name writes
// none.
func TestFormatWritesAnAbsentLeafNameList(t *testing.T) {
	_, operatorPEM := testKey(t)
	_, anchorPEM := testKey(t)
	document := testDocumentFor(t, operatorPEM, anchorPEM)
	document.LeafDNSNames = nil
	data, err := Format(document)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.DNSSANPatterns) != 1 {
		t.Fatalf("DNS SAN rules = %v", cfg.DNSSANPatterns)
	}
}

func TestFormatCarriesTheGenerationByteForByte(t *testing.T) {
	_, operatorPEM := testKey(t)
	_, anchorPEM := testKey(t)
	document := testDocumentFor(t, operatorPEM, anchorPEM)
	connected, err := Format(document)
	if err != nil {
		t.Fatal(err)
	}
	if carried, err := initdata.LaunchGeneration(connected); err != nil || carried != nil {
		t.Fatalf("a connected cluster's launch file carries %q, %v", carried, err)
	}
	offline, err := Format(offlineDocumentFor(t, operatorPEM, anchorPEM))
	if err != nil {
		t.Fatal(err)
	}
	carried, err := initdata.LaunchGeneration(offline)
	if err != nil || string(carried) != testutil.GenerationFile {
		t.Fatalf("an offline cluster's launch file carries %q, %v", carried, err)
	}
}

func TestFormatRefusesWhatIsNotAGeneration(t *testing.T) {
	_, operatorPEM := testKey(t)
	_, anchorPEM := testKey(t)
	for name, file := range map[string]string{
		"an empty file":          "",
		"a file with no objects": `{"prepared_at":"2026-12-01T10:00:00Z","objects":[]}`,
	} {
		document := offlineDocumentFor(t, operatorPEM, anchorPEM)
		document.Generation = []byte(file)
		if _, err := Format(document); err == nil || !strings.Contains(err.Error(), "collateral") {
			t.Errorf("%s: Format = %v, want a refusal naming collateral", name, err)
		}
	}
}

func TestFormatRefusesAGenerationThatTakesTheLaunchFileOverItsCap(t *testing.T) {
	_, operatorPEM := testKey(t)
	_, anchorPEM := testKey(t)
	document := offlineDocumentFor(t, operatorPEM, anchorPEM)
	paddedToItsOwnCap := testutil.GenerationFile + strings.Repeat(" ", generation.MaxBytes-len(testutil.GenerationFile))
	document.Generation = []byte(paddedToItsOwnCap)
	if _, err := Format(document); err == nil || !strings.Contains(err.Error(), strconv.Itoa(initdata.MaxSize)) {
		t.Fatalf("Format = %v, want a refusal naming the launch file's cap", err)
	}
}
