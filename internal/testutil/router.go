package testutil

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/certtest"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// CloseEveryResponse wraps h like an nginx location with keepalive_timeout 0:
// every response carries Connection: close.
func CloseEveryResponse(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		h.ServeHTTP(w, r)
	})
}

// NewRouterServer stands in for a router front door: a TLS server whose
// serving cert has no armTLS extension and which serves only its discovery
// document at /v1/discovery. ApproveAll accepts the document's evidence.
func NewRouterServer(t testing.TB) *httptest.Server {
	t.Helper()
	leaf := certtest.NewSelfSignedLeaf(t, certtest.LeafSpec{CommonName: "router"})
	doc, err := json.Marshal(types.DiscoveryDocument{
		Version:   "1",
		PublicTLS: types.PublicTLSDiscovery{Mode: types.FrontDoorModeTA},
		TATLS: types.TATLSDiscovery{
			CertificatePEM: string(leaf.PEM),
		},
		Attestation: types.AttestationDiscovery{
			Challenge: base64.StdEncoding.EncodeToString([]byte("issuance-challenge")),
			Platform:  string(teetypes.PlatformAzSNP),
			Evidence:  json.RawMessage(`{"hcl_report":"fake"}`),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/discovery", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf.TLS()}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}
