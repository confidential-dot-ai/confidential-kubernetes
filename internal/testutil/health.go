package testutil

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
)

// GenerationFile is a well-formed generation file that no vendor signed.
const GenerationFile = `{"prepared_at":"2026-12-01T10:00:00Z","objects":[` + unsignedIntelObjects + `]}` + "\n"

// unsignedIntelObjects are Intel's four TDX objects under their URLs, signed by no one.
const unsignedIntelObjects = `{"url":"https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00a06d080000","body":"AA==","issuer_chain":"x"},` +
	`{"url":"https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity","body":"AA==","issuer_chain":"x"},` +
	`{"url":"https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der","body":"AA==","issuer_chain":"x"},` +
	`{"url":"https://certificates.trustedservices.intel.com/IntelSGXRootCA.der","body":"AA=="}`

// AMDGenerationFile is a well-formed generation file of one Genoa chip's VCEK
// and its family's CRL, signed by no one.
const AMDGenerationFile = `{"prepared_at":"2026-12-01T10:00:00Z",` +
	`"snp_min_tcb":{"Genoa":{"bootloader":10,"tee":0,"snp":27,"microcode":28}},"objects":[` +
	`{"url":"https://kdsintf.amd.com/vcek/v1/Genoa/b5f90000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000?blSPL=10&teeSPL=00&snpSPL=27&ucodeSPL=28","body":"AA=="},` +
	`{"url":"https://kdsintf.amd.com/vcek/v1/Genoa/crl","body":"AA=="}]}` + "\n"

// LaterGenerationFile is GenerationFile prepared again, six months on.
const LaterGenerationFile = `{"prepared_at":"2027-06-01T10:00:00Z","objects":[` + unsignedIntelObjects + `]}` + "\n"

// StockHealth is the health of an attestation-api that fetches from the vendors.
const StockHealth = `{"status":"ok","mode":"stock"}`

// SiteHealth is the health of an attestation-api that loaded generationFile.
func SiteHealth(generationFile string) string {
	return fmt.Sprintf(`{"status":"ok","mode":"site","generation":"%x"}`, sha256.Sum256([]byte(generationFile)))
}

// WithHealth serves the attestation-api at target, its health answered with
// the given JSON.
func WithHealth(t testing.TB, target, health string) string {
	t.Helper()
	upstream, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	attestationAPI := httputil.NewSingleHostReverseProxy(upstream)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.Write([]byte(health))
			return
		}
		attestationAPI.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL
}
