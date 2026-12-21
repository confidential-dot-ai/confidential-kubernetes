package armtls

import (
	"crypto/elliptic"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/certtest"
)

func TestVerifyChain(t *testing.T) {
	t.Parallel()
	root := certtest.NewCA(t, "mesh")
	ca, other := root.Cert, certtest.NewCA(t, "other").Cert
	leaf := caSignedLeafDER(t, root.Key, ca)
	now := time.Now()
	both := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	clientOnly := root.IssueLeaf(t, certtest.LeafSpec{
		CommonName:  "peer",
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}).DER
	inter := root.IssueIntermediate(t, "intermediate", x509.ExtKeyUsageClientAuth)
	clientOnlyIssuer := inter.Cert
	underClientOnlyIssuer := inter.IssueLeaf(t, certtest.LeafSpec{
		CommonName:  "peer",
		NotBefore:   now.Add(-time.Minute),
		NotAfter:    now.Add(time.Hour),
		ExtKeyUsage: both,
	}).DER
	p521 := root.IssueLeaf(t, certtest.LeafSpec{
		CommonName:  "peer",
		Curve:       elliptic.P521(),
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(time.Hour),
		ExtKeyUsage: both,
	}).DER
	notYetValid := root.IssueLeaf(t, certtest.LeafSpec{
		CommonName:  "peer",
		NotBefore:   now.Add(2 * time.Minute),
		NotAfter:    now.Add(62 * time.Minute),
		ExtKeyUsage: both,
	}).DER
	pool := func(certs ...*x509.Certificate) *x509.CertPool {
		p := x509.NewCertPool()
		for _, c := range certs {
			p.AddCert(c)
		}
		return p
	}
	tests := []struct {
		name    string
		raw     [][]byte
		roots   *x509.CertPool
		purpose x509.ExtKeyUsage
		now     time.Time
		wantErr string
	}{
		{"chain to root", [][]byte{leaf}, pool(ca), x509.ExtKeyUsageServerAuth, now, ""},
		{"chain to root as a client", [][]byte{leaf}, pool(ca), x509.ExtKeyUsageClientAuth, now, ""},
		{"chain to another CA", [][]byte{leaf}, pool(other), x509.ExtKeyUsageServerAuth, now, "peer chain"},
		{"nil roots", [][]byte{leaf}, nil, x509.ExtKeyUsageServerAuth, now, "no trust anchors"},
		{"no certificate", nil, pool(ca), x509.ExtKeyUsageServerAuth, now, "no peer certificate"},
		{"garbage leaf", [][]byte{{0x30, 0x01}}, pool(ca), x509.ExtKeyUsageServerAuth, now, "parse peer cert"},
		{"garbage intermediate", [][]byte{leaf, {0x30, 0x01}}, pool(ca), x509.ExtKeyUsageServerAuth, now, "parse peer intermediate"},
		{"expired leaf", [][]byte{leaf}, pool(ca), x509.ExtKeyUsageServerAuth, now.Add(2 * time.Hour), "is after"},
		{"leaf without the purpose", [][]byte{clientOnly}, pool(ca), x509.ExtKeyUsageServerAuth, now, "does not permit serverAuth"},
		{"leaf on an unsupported curve", [][]byte{p521}, pool(ca), x509.ExtKeyUsageServerAuth, now, "want P-256 or P-384"},
		{"leaf not yet valid", [][]byte{notYetValid}, pool(ca), x509.ExtKeyUsageServerAuth, now, "is before"},
		{"issuer without the purpose", [][]byte{underClientOnlyIssuer, clientOnlyIssuer.Raw}, pool(ca), x509.ExtKeyUsageServerAuth, now, "peer chain"},
		{"issuer with the purpose", [][]byte{underClientOnlyIssuer, clientOnlyIssuer.Raw}, pool(ca), x509.ExtKeyUsageClientAuth, now, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := verifyPeerChain(tc.raw, tc.roots, tc.purpose, tc.now, "armtls: peer chain")
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("verifyPeerChain() error = %v, want the parsed leaf", err)
				}
				if got == nil {
					t.Fatal("verifyPeerChain() = nil leaf, want the parsed leaf")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("verifyPeerChain() error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}
