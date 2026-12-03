package launchbinding

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

var (
	connectedLaunchFile = []byte("schemaVersion: c8s-ta/v1\n")
	offlineLaunchFile   = []byte("schemaVersion: c8s-ta/v1\ncollateral: |\n  " + testutil.GenerationFile)
)

// verifierReporting serves an attestation-api whose health is the given JSON.
func verifierReporting(t *testing.T, health string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(health))
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func TestCheckVerifierCollateral(t *testing.T) {
	loaded := testutil.SiteHealth(testutil.GenerationFile)
	for name, tc := range map[string]struct {
		launchFile []byte
		health     string
		refused    bool
	}{
		"an offline launch file, its generation loaded": {
			launchFile: offlineLaunchFile,
			health:     loaded,
		},
		"an offline launch file, another generation loaded": {
			launchFile: offlineLaunchFile,
			health:     testutil.SiteHealth("another"),
			refused:    true,
		},
		"an offline launch file, a site verifier naming no generation": {
			launchFile: offlineLaunchFile,
			health:     `{"status":"ok","mode":"site"}`,
			refused:    true,
		},
		"an offline launch file, a stock verifier": {
			launchFile: offlineLaunchFile,
			health:     testutil.StockHealth,
			refused:    true,
		},
		"an offline launch file, a verifier reporting no mode": {
			launchFile: offlineLaunchFile,
			health:     strings.Replace(loaded, `"mode":"site",`, ``, 1),
			refused:    true,
		},
		"an offline launch file, a mode this guest does not know": {
			launchFile: offlineLaunchFile,
			health:     strings.Replace(loaded, `"mode":"site"`, `"mode":"SITE"`, 1),
			refused:    true,
		},
		"a connected launch file, a stock verifier": {
			launchFile: connectedLaunchFile,
			health:     testutil.StockHealth,
		},
		"a connected launch file, a verifier reporting no mode": {
			launchFile: connectedLaunchFile,
			health:     `{"status":"ok"}`,
		},
		"a connected launch file, a site verifier": {
			launchFile: connectedLaunchFile,
			health:     loaded,
			refused:    true,
		},
		"a connected launch file, a stock verifier naming a generation": {
			launchFile: connectedLaunchFile,
			health:     strings.Replace(loaded, `"mode":"site"`, `"mode":"stock"`, 1),
			refused:    true,
		},
		"a launch file naming an empty collateral": {
			launchFile: []byte("schemaVersion: c8s-ta/v1\ncollateral: \"\"\n"),
			health:     testutil.StockHealth,
			refused:    true,
		},
		"a launch file naming a null collateral": {
			launchFile: []byte("schemaVersion: c8s-ta/v1\ncollateral: null\n"),
			health:     testutil.StockHealth,
			refused:    true,
		},
		"a launch file naming a collateral that is not a generation file": {
			launchFile: []byte("schemaVersion: c8s-ta/v1\ncollateral: '{}'\n"),
			health:     testutil.SiteHealth("{}"),
			refused:    true,
		},
		"a launch file naming a collateral that is not a string": {
			launchFile: []byte("schemaVersion: c8s-ta/v1\ncollateral:\n  prepared_at: 2026-12-01\n"),
			health:     testutil.StockHealth,
			refused:    true,
		},
		"a launch file that is not a configuration": {
			launchFile: []byte("- not a mapping\n"),
			health:     testutil.StockHealth,
			refused:    true,
		},
		"a health answer that does not say ok": {
			launchFile: connectedLaunchFile,
			health:     `{}`,
			refused:    true,
		},
		"a health answer that is not JSON": {
			launchFile: connectedLaunchFile,
			health:     `ok`,
			refused:    true,
		},
	} {
		err := CheckVerifierCollateral(t.Context(), verifierReporting(t, tc.health), tc.launchFile)
		if refused := err != nil; refused != tc.refused {
			t.Errorf("%s: refused = %t, want %t: %v", name, refused, tc.refused, err)
		}
	}
}

func TestCheckVerifierCollateralRefusesAnUnhealthyVerifier(t *testing.T) {
	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"status":"starting","mode":"stock"}`, http.StatusServiceUnavailable)
	}))
	defer unhealthy.Close()
	if err := CheckVerifierCollateral(t.Context(), unhealthy.URL, connectedLaunchFile); err == nil {
		t.Fatal("accepted a verifier whose health answered 503")
	}
}
