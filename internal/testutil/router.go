package testutil

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/certtest"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// DiscoverySpec describes a test router discovery document.
type DiscoverySpec struct {
	CertDER   []byte
	Challenge []byte
	Mode      types.FrontDoorMode
	Platform  string
	Evidence  json.RawMessage
}

// DiscoveryDocument marshals a v1 router discovery document from spec.
func DiscoveryDocument(t testing.TB, spec DiscoverySpec) []byte {
	t.Helper()
	doc, err := json.Marshal(types.DiscoveryDocument{
		Version:   "1",
		PublicTLS: types.PublicTLSDiscovery{Mode: spec.Mode},
		TATLS: types.TATLSDiscovery{
			CertificatePEM: string(certtest.PEMCerts(spec.CertDER)),
		},
		Attestation: types.AttestationDiscovery{
			Challenge: base64.StdEncoding.EncodeToString(spec.Challenge),
			Platform:  spec.Platform,
			Evidence:  spec.Evidence,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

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
	return StartTLSServer(t, leaf.TLS(), NewRouterHandler(t, leaf.DER, []byte("issuance-challenge"), nil))
}

// NewRouterHandler serves /v1/discovery for certDER and challenge, delegating other routes to extra.
func NewRouterHandler(t testing.TB, certDER, challenge []byte, extra http.Handler) http.Handler {
	t.Helper()
	doc := DiscoveryDocument(t, DiscoverySpec{
		CertDER:   certDER,
		Challenge: challenge,
		Mode:      types.FrontDoorModeTA,
		Platform:  string(teetypes.PlatformAzSNP),
		Evidence:  json.RawMessage(`{"hcl_report":"fake"}`),
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/discovery", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	})
	if extra != nil {
		mux.Handle("/", extra)
	}
	return mux
}
