package ta

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/remote/mockapi"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/timeserver"
)

// timeServerLaunchFile is a launch file naming servers, and the attester of a
// VM launched with bound.
func timeServerLaunchFile(t *testing.T, servers []string, bound []byte) (path, attester string, document []byte) {
	t.Helper()
	var fields map[string]any
	if err := yaml.Unmarshal(measuredDocument(t, cluster{operatorPEM: operatorKeysPEM(t), workloads: map[string]string{"attestation-api": digestA}}), &fields); err != nil {
		t.Fatal(err)
	}
	if servers != nil {
		fields["timeServers"] = servers
	}
	document, err := yaml.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "ta-config.yaml")
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	if bound == nil {
		bound = document
	}
	stub := mockapi.New(t)
	stub.SetPlatform(teetypes.PlatformSNP)
	verdict := mockapi.PassingVerdict(strings.Repeat("ab", 48))
	hostData := runtimemeasure.HostData(bound)
	verdict.Claims.InitData = hostData[:]
	stub.SetVerdict(verdict)
	return path, stub.URL(), document
}

func TestTimeSourcesWritesTheLaunchFilesServers(t *testing.T) {
	root := t.TempDir()
	fragment := filepath.Join(root, timeserver.ChronyDir, "fallback.conf")

	path, attester, _ := timeServerLaunchFile(t, []string{"10.0.0.10"}, nil)
	if err := writeTimeSources(context.Background(), root, path, attester); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(fragment); err != nil || string(got) != "server 10.0.0.10 iburst\nminsources 1\n" {
		t.Fatalf("fragment = %q, %v", got, err)
	}

	path, attester, _ = timeServerLaunchFile(t, nil, nil)
	if err := writeTimeSources(context.Background(), root, path, attester); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fragment); !os.IsNotExist(err) {
		t.Fatalf("a launch file without servers left the fragment: %v", err)
	}
}

// A file the launch did not bind adds no server: the host could otherwise
// name its own time source.
func TestTimeSourcesRefusesAnUnboundLaunchFile(t *testing.T) {
	root := t.TempDir()
	fragment := filepath.Join(root, timeserver.ChronyDir, "fallback.conf")
	if err := timeserver.WriteChrony(root, []string{"10.0.0.9"}); err != nil {
		t.Fatal(err)
	}
	path, attester, _ := timeServerLaunchFile(t, []string{"10.0.0.10"}, []byte("another launch file"))
	err := writeTimeSources(context.Background(), root, path, attester)
	if err == nil || !strings.Contains(err.Error(), "launched with") {
		t.Fatalf("writeTimeSources = %v, want a launch-binding refusal", err)
	}
	if _, err := os.Stat(fragment); !os.IsNotExist(err) {
		t.Fatalf("a refused launch file left a fragment: %v", err)
	}
}
