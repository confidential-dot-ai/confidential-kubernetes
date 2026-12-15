package testutil

import (
	"context"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/certtest"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// TestMeasurement is a syntactically valid SHA-384 launch measurement, the one
// ApproveAll reports.
const TestMeasurement = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// ApproveAll is a verifier that accepts any evidence as this cluster's Trust Authority VM:
// a report at TestMeasurement on the platform the evidence names, launched
// with TALaunchFile, which is what TAPinDocument pins. A test then exercises
// what a command does with a verified endpoint.
func ApproveAll() VerifierStub {
	return func(_ context.Context, platform string, _ json.RawMessage, _ localverify.Params) (*teetypes.VerificationResult, error) {
		match := true
		result := &teetypes.VerificationResult{Platform: teetypes.NormalizePlatform(platform), SignatureValid: true, ReportDataMatch: &match}
		result.Claims.LaunchDigest = TestMeasurement
		binding := runtimemeasure.HostData([]byte(TALaunchFile))
		result.Claims.InitData = binding[:]
		return result, nil
	}
}

// MeshCA mints a self-signed CA certificate standing in for one Trust Authority's mesh CA
// and returns its DER. Two calls produce two distinct CAs.
func MeshCA(t testing.TB, cn string) []byte {
	t.Helper()
	return certtest.NewCA(t, cn).DER
}

// PEMCerts renders DER certificates as a PEM bundle, as Trust Authority serves /ca.
func PEMCerts(ders ...[]byte) []byte {
	return certtest.PEMCerts(ders...)
}

// armtlsServingCert mints the self-signed armTLS serving certificate a direct
// Trust Authority presents. Each call has a fresh key, so two servers are two peers that
// attest identically.
func armtlsServingCert(t testing.TB) tls.Certificate {
	t.Helper()
	embedded, err := json.Marshal(teetypes.AttestationEvidence{
		Platform: teetypes.PlatformSNP,
		Evidence: json.RawMessage(`{"report":"fake"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	ext, err := armtls.MarshalExtension(&armtls.Attestation{Family: armtls.TEETypeSEVSNP, Report: embedded})
	if err != nil {
		t.Fatal(err)
	}
	return certtest.NewSelfSignedLeaf(t, certtest.LeafSpec{
		CommonName:      "ta",
		DNSNames:        []string{"localhost"},
		ExtraExtensions: []pkix.Extension{ext},
	}).TLS()
}

// NewARMTLSServer serves h over TLS with a fresh armTLS serving certificate.
func NewARMTLSServer(t testing.TB, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{armtlsServingCert(t)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// ReroutingProxy forwards TCP connections to one server until Reroute names
// another: a client that redials after Reroute lands on a different peer at the
// same address, as it would behind a host that reroutes it.
type ReroutingProxy struct {
	// URL is the https address clients dial.
	URL string

	mu     sync.Mutex
	target *httptest.Server
}

// NewReroutingProxy starts a proxy whose connections reach target.
func NewReroutingProxy(t testing.TB, target *httptest.Server) *ReroutingProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &ReroutingProxy{URL: "https://" + l.Addr().String(), target: target}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			addr := strings.TrimPrefix(p.target.URL, "https://")
			p.mu.Unlock()
			go pipe(c, addr)
		}
	}()
	t.Cleanup(func() { l.Close() })
	return p
}

// Reroute sends connections accepted from now on to target. Connections
// already open stay where they are.
func (p *ReroutingProxy) Reroute(target *httptest.Server) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.target = target
}

func pipe(c net.Conn, addr string) {
	defer c.Close()
	up, err := net.Dial("tcp", addr)
	if err != nil {
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}
