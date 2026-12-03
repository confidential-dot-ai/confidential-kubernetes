package taconn

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

func TestHTTPClientRouterFrontDoor(t *testing.T) {
	router := testutil.NewRouterServer(t)
	reject := testutil.VerifierStub(func(context.Context, string, json.RawMessage, localverify.Params) (*teetypes.VerificationResult, error) {
		return nil, localverify.ErrMeasurementNotAllowed
	})
	for _, tc := range []struct {
		name     string
		directTA bool
		verifier PinVerifier
		wantErr  string
	}{
		{name: "allowlist", verifier: testutil.ApproveAll()},
		{name: "direct Trust Authority", directTA: true, verifier: testutil.ApproveAll(), wantErr: "--ta-address"},
		{name: "direct Trust Authority pinned to the Trust Authority", directTA: true, verifier: reject, wantErr: "--ta-address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := Options{
				URL:      router.URL,
				Timeout:  5 * time.Second,
				Verifier: tc.verifier,
				DirectTA: tc.directTA,
			}
			if tc.directTA {
				o.MeasurementsConfig = testutil.TAPinFile(t)
			} else {
				o.Measurements = []string{testutil.TestMeasurement}
			}
			hc, err := o.HTTPClient(context.Background())
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("HTTPClient(%s) = %v, want a client", router.URL, err)
				}
				hc.CloseIdleConnections()
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("HTTPClient(%s) = %v, want an error containing %q", router.URL, err, tc.wantErr)
			}
		})
	}
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAnOfflineClustersGenerationAppliesToRouterDiscovery(t *testing.T) {
	router := testutil.NewRouterServer(t)
	offlineLaunchFile := "schemaVersion: c8s-ta/v1\ncollateral: " + strconv.Quote(testutil.GenerationFile)
	for name, o := range map[string]Options{
		"router pins and --collateral": {
			Measurements: []string{testutil.TestMeasurement},
			Collateral:   writeFile(t, "generation.json", testutil.GenerationFile),
		},
		"a Trust Authority pin that carries the generation": {
			MeasurementsConfig: writeFile(t, "ta-pin.json", testutil.TDXTAPinDocument(testutil.TestMeasurement, offlineLaunchFile)),
		},
	} {
		o.URL, o.Timeout = router.URL, time.Second
		if _, err := o.HTTPClient(t.Context()); err == nil || !strings.Contains(err.Error(), "an offline cluster verifies TDX evidence only") {
			t.Errorf("%s: a router offered SNP evidence to a command verifying an offline cluster: %v", name, err)
		}
	}
}

func TestRouterPinsAloneVerifyWithTheVendors(t *testing.T) {
	o := Options{}
	source, err := o.collateralSource(refvalues.FromFlags([][]byte{{0xab}}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, connected := source.(localverify.Vendors); !connected {
		t.Fatalf("a router's pins select %T, want the vendors' services", source)
	}
}

func TestCollateralRefusesPlaintext(t *testing.T) {
	o := Options{
		URL:        "http://ta.example",
		Insecure:   true,
		Collateral: "generation.json",
	}
	if err := o.CheckEndpoint(); err == nil || !strings.Contains(err.Error(), "--collateral requires https") {
		t.Fatalf("a generation was accepted for a connection that verifies no evidence: %v", err)
	}
}
