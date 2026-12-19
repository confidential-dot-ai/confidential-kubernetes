package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"testing"
)

// ta-attest attests the installed leaf as served from this TEE, so the sidecar
// installs only the certificate it ordered: one for another key, or for other
// names, leaves nothing behind.
func TestEnsureInstallsOnlyTheCertificateItOrdered(t *testing.T) {
	t.Parallel()
	foreign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		misissue  func(*x509.CertificateRequest)
		installed bool
	}{
		{"what it ordered", func(*x509.CertificateRequest) {}, true},
		{"a key the sidecar does not hold", func(csr *x509.CertificateRequest) { csr.PublicKey = &foreign.PublicKey }, false},
		{"a name it did not order", func(csr *x509.CertificateRequest) { csr.DNSNames = append(csr.DNSNames, "unordered.example.com") }, false},
		{"an address it did not order", func(csr *x509.CertificateRequest) { csr.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 1)} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := newManager("", "", t.TempDir(), t.TempDir(), testDomains, slog.Default())
			challengeSrv := httptest.NewServer(mgr.handler())
			t.Cleanup(challengeSrv.Close)
			ca := newFakeACME(t, newTestCA(t), challengeSrv.URL)
			ca.misissue = tc.misissue
			mgr.directoryURL = ca.directoryURL()

			mgr.ensure(t.Context())

			for _, file := range []string{mgr.certPath(), mgr.keyPath()} {
				_, err := os.Stat(file)
				if installed := !errors.Is(err, os.ErrNotExist); installed != tc.installed {
					t.Fatalf("a certificate for %s: %s written = %v, want %v", tc.name, file, installed, tc.installed)
				}
			}
		})
	}
}
