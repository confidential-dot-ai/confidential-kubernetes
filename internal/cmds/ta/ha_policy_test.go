package ta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote/mockapi"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// Genesis evidence verified under no pins would accept any TEE.
func TestVerifyEvidenceRefusesNoPins(t *testing.T) {
	err := verifyEvidence("http://127.0.0.1:1")(context.Background(), armtls.Pins{}, []byte(`{}`), make([]byte, 48))
	if !errors.Is(err, armtls.ErrUnpinned) {
		t.Fatalf("verifyEvidence = %v, want ErrUnpinned", err)
	}
}

func TestLaunchChainRefuses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		launch string
	}{
		{name: "no worker document", launch: "schemaVersion: c8s-ta/v1\n"},
		{name: "not YAML", launch: "{"},
		{name: "a worker document without ta.chain", launch: "schemaVersion: c8s-worker/v1\nta:\n  address: ta:443\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if pin, err := launchChain([]byte(tc.launch)); err == nil {
				t.Fatalf("launchChain = %q, want an error", pin)
			}
		})
	}
}

// Genesis evidence goes to the attestation API with the report data it must
// bind, and passes only under a pin of its build and a matching verdict.
func TestGenesisEvidenceRoundTrip(t *testing.T) {
	measurement, launchFile := strings.Repeat("a1", 48), "schemaVersion: c8s-ta/v1"
	passing := func() mockapi.Verdict {
		v := mockapi.PassingVerdict(measurement)
		hostData := sha256.Sum256([]byte(launchFile))
		v.Claims.InitData = hostData[:]
		return v
	}
	pins := func(m string) armtls.Pins {
		values, err := refvalues.Parse([]byte(testutil.TAPinDocument(m, launchFile)))
		if err != nil {
			t.Fatal(err)
		}
		return armtls.Pins(values.Policy())
	}
	for _, tc := range []struct {
		name    string
		pins    armtls.Pins
		verdict mockapi.Verdict
		ok      bool
	}{
		{
			name:    "accepted build",
			pins:    pins(measurement),
			verdict: passing(),
			ok:      true,
		},
		{
			name:    "another build",
			pins:    pins(strings.Repeat("b2", 48)),
			verdict: passing(),
		},
		{
			name: "other report data",
			pins: pins(measurement),
			verdict: func() mockapi.Verdict {
				v := passing()
				v.ReportDataMatch = teetypes.Ptr(false)
				return v
			}(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := mockapi.New(t)
			stub.SetPlatform(teetypes.PlatformSNP)
			stub.SetVerdict(tc.verdict)
			reportData := bytes.Repeat([]byte{7}, 48)
			evidence, err := attestReportData(stub.URL())(context.Background(), reportData)
			if err != nil {
				t.Fatal(err)
			}
			err = verifyEvidence(stub.URL())(context.Background(), tc.pins, evidence, reportData)
			if tc.ok != (err == nil) {
				t.Fatalf("verifyEvidence = %v, want ok %v", err, tc.ok)
			}
			if got := stub.VerifyRequests(); len(got) != 1 || !bytes.Equal(got[0].Params.ExpectedReportData, reportData) {
				t.Fatalf("the attestation API was asked %+v", got)
			}
		})
	}
}

func TestLaunchChain(t *testing.T) {
	pin := "3:" + strings.Repeat("ab", 32)
	got, err := launchChain([]byte("schemaVersion: c8s-worker/v1\nta:\n  chain: \"" + pin + "\"\n"))
	if err != nil || got != pin {
		t.Fatalf("launchChain = %q, %v, want %q", got, err, pin)
	}
}
