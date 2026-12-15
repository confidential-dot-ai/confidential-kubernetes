package acme

import (
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/certtest"
)

// testCA mints a WebPKI-shaped CA and signs leaves for it.
type testCA struct {
	*certtest.CA
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	now := time.Now()
	return &testCA{CA: certtest.NewCAWithValidity(t, "Fake ACME CA", now.Add(-time.Hour), now.Add(24*time.Hour))}
}

// sign issues a leaf for a CSR, preserving its SANs (the fake CA's finalize
// path). Returns chain PEM (leaf + CA).
func (ca *testCA) sign(t *testing.T, csr *x509.CertificateRequest) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     csr.DNSNames,
		IPAddresses:  csr.IPAddresses,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	return certtest.PEMCerts(der, ca.DER)
}

// backdatedCert issues a leaf for dnsNames whose validity window started in
// the past.
func backdatedCert(t *testing.T, ca *testCA, dnsNames []string, notBeforeOffset, remaining time.Duration) (keyPEM, chainPEM []byte) {
	t.Helper()
	now := time.Now()
	leaf := ca.IssueLeaf(t, certtest.LeafSpec{
		CommonName: dnsNames[0],
		NotBefore:  now.Add(notBeforeOffset),
		NotAfter:   now.Add(remaining),
		DNSNames:   dnsNames,
	})
	return leaf.KeyPEM, certtest.PEMCerts(leaf.DER, ca.DER)
}
