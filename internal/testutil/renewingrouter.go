package testutil

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/certtest"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// RenewingRouter stands in for a one-replica router front door whose get-cert
// renews the serving certificate: each renewal is a new key issued under the
// mesh CA, presented from the next handshake on, with a discovery document
// attesting it. Requests other than discovery go to the backend.
type RenewingRouter struct {
	*httptest.Server
	t testing.TB

	mu               sync.Mutex
	ca               *certtest.CA
	serving          tls.Certificate              // presented from the next handshake on
	doc              []byte                       // served at /v1/discovery
	leafByClientAddr map[string]*x509.Certificate // set by each handshake, before any request on it
}

// RouterEvidence is the evidence a RenewingRouter's document carries: it names
// the serving cert it attests, so a verifier stub can tell renewals apart.
type RouterEvidence struct {
	ServingCertSHA256 string `json:"serving_cert_sha256"`
}

// NewRenewingRouter starts a RenewingRouter in front of the handler backend
// returns for it.
func NewRenewingRouter(t testing.TB, backend func(*RenewingRouter) http.Handler) *RenewingRouter {
	t.Helper()
	r := &RenewingRouter{t: t, ca: certtest.NewCA(t, "c8s mesh CA"), leafByClientAddr: map[string]*x509.Certificate{}}
	r.Renew()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/discovery", r.serveDocument)
	mux.Handle("/", backend(r))
	r.Server = httptest.NewUnstartedServer(mux)
	// GetConfigForClient, not GetCertificate: an IP dial sends no server name,
	// and crypto/tls then skips GetCertificate.
	r.TLS = &tls.Config{GetConfigForClient: r.configForHandshake}
	r.StartTLS()
	t.Cleanup(r.Close)
	return r
}

// Renew issues a new key and leaf under the mesh CA and a document attesting it.
func (r *RenewingRouter) Renew() {
	r.RenewLeaf()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.doc = routerDocument(r.t, r.serving.Leaf)
}

// RenewLeaf issues a new key and leaf but keeps serving the previous document,
// as get-cert does between publishing a leaf and rewriting the document.
func (r *RenewingRouter) RenewLeaf() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.serving = r.ca.IssueLeaf(r.t, certtest.LeafSpec{CommonName: "router"}).TLS()
}

// RenewUnderNewCA renews under a new mesh CA key: what another deployment's
// router presents, or one whose Trust Authority changed its CA key.
func (r *RenewingRouter) RenewUnderNewCA() {
	r.mu.Lock()
	r.ca = certtest.NewCA(r.t, "c8s mesh CA")
	r.mu.Unlock()
	r.Renew()
}

// Leaf returns the leaf the next handshake presents.
func (r *RenewingRouter) Leaf() *x509.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.serving.Leaf
}

// LeafOf returns the leaf presented on the connection req arrived on.
func (r *RenewingRouter) LeafOf(req *http.Request) *x509.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.leafByClientAddr[req.RemoteAddr]
}

func (r *RenewingRouter) configForHandshake(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.leafByClientAddr[hello.Conn.RemoteAddr().String()] = r.serving.Leaf
	return &tls.Config{Certificates: []tls.Certificate{r.serving}}, nil
}

func (r *RenewingRouter) serveDocument(w http.ResponseWriter, _ *http.Request) {
	r.mu.Lock()
	doc := r.doc
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(doc)
}

func routerDocument(t testing.TB, leaf *x509.Certificate) []byte {
	t.Helper()
	sum := sha256.Sum256(leaf.Raw)
	evidence, err := json.Marshal(RouterEvidence{ServingCertSHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(types.DiscoveryDocument{
		Version:   "1",
		PublicTLS: types.PublicTLSDiscovery{Mode: "ta"},
		TATLS: types.TATLSDiscovery{
			CertificatePEM: string(certtest.PEMCerts(leaf.Raw)),
		},
		Attestation: types.AttestationDiscovery{
			Challenge: base64.StdEncoding.EncodeToString([]byte("issuance-challenge")),
			Platform:  string(teetypes.PlatformAzSNP),
			Evidence:  evidence,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}
