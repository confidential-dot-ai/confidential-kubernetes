package ta

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/remote/mockapi"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
)

// The chrony fragment comes only from a bound launch file, and a bound file
// naming no servers removes it.
func TestRunMeasuredConfigWritesTheBoundTimeServers(t *testing.T) {
	fragment := filepath.Join(t.TempDir(), "fallback.conf")
	run := func(servers string, bound bool) error {
		document := append(measuredDocument(t, cluster{operatorPEM: operatorKeysPEM(t), workloads: map[string]string{"attestation-api": digestA}}), servers...)
		path := filepath.Join(t.TempDir(), "ta-config.yaml")
		if err := os.WriteFile(path, document, 0o600); err != nil {
			t.Fatal(err)
		}
		if !bound {
			document = []byte("another launch file")
		}
		stub := mockapi.New(t)
		stub.SetPlatform(teetypes.PlatformSNP)
		verdict := mockapi.PassingVerdict(strings.Repeat("ab", 48))
		hostData := runtimemeasure.HostData(document)
		verdict.Claims.InitData = hostData[:]
		stub.SetVerdict(verdict)
		return runMeasuredConfig(t.Context(), config{configPath: path, attestationApiURL: stub.URL(), logLevel: pastTheBinding, timeServersFile: fragment})
	}
	servers := "timeServers: [10.0.0.10]\n"
	if err := run(servers, false); err == nil {
		t.Fatal("an unbound launch file was accepted")
	}
	if _, err := os.Stat(fragment); !os.IsNotExist(err) {
		t.Fatalf("an unbound launch file wrote the fragment: %v", err)
	}
	if err := run(servers, true); !stoppedPastTheBinding(err) {
		t.Fatalf("run = %v, want startup past the binding", err)
	}
	if got, err := os.ReadFile(fragment); err != nil || string(got) != "server 10.0.0.10 iburst\nauthselectmode ignore\nminsources 1\nmakestep 1 0\n" {
		t.Fatalf("fragment = %q, %v", got, err)
	}
	if err := run("", true); !stoppedPastTheBinding(err) {
		t.Fatalf("run = %v, want startup past the binding", err)
	}
	if _, err := os.Stat(fragment); !os.IsNotExist(err) {
		t.Fatalf("a launch file without servers left the fragment: %v", err)
	}
}
