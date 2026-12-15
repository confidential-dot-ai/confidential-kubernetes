package certtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestNewCAAndRenew(t *testing.T) {
	ca := NewCA(t, "test-ca")
	if !ca.Cert.IsCA || ca.Cert.Subject.CommonName != "test-ca" || ca.Cert.SerialNumber.Sign() <= 0 || !bytes.Equal(ca.PEM, PEMCerts(ca.DER)) {
		t.Fatalf("unexpected CA cert: IsCA=%v CN=%q serial=%v", ca.Cert.IsCA, ca.Cert.Subject.CommonName, ca.Cert.SerialNumber)
	}
	now := time.Now().UTC().Truncate(time.Second)
	notBefore, notAfter := now.Add(-2*time.Hour), now.Add(48*time.Hour)
	renewed := ca.Renew(t, notBefore, notAfter)
	if !renewed.Key.Equal(ca.Key) || !bytes.Equal(renewed.Cert.SubjectKeyId, ca.Cert.SubjectKeyId) || renewed.Cert.SerialNumber.Cmp(ca.Cert.SerialNumber) == 0 {
		t.Fatal("Renew did not preserve key/SKI with a fresh serial")
	}
	if !renewed.Cert.NotBefore.Equal(notBefore) || !renewed.Cert.NotAfter.Equal(notAfter) {
		t.Fatalf("Renew validity = [%v, %v], want [%v, %v]", renewed.Cert.NotBefore, renewed.Cert.NotAfter, notBefore, notAfter)
	}
	inter := ca.IssueIntermediate(t, "inter", x509.ExtKeyUsageServerAuth)
	if err := inter.Renew(t, now.Add(-time.Hour), now.Add(24*time.Hour)).Cert.CheckSignatureFrom(ca.Cert); err != nil {
		t.Fatalf("renewed intermediate is not signed by root: %v", err)
	}
}

func TestIssueIntermediateAndLeaf(t *testing.T) {
	root := NewCA(t, "root")
	inter := root.IssueIntermediate(t, "intermediate", x509.ExtKeyUsageServerAuth)
	leaf := inter.IssueLeaf(t, LeafSpec{CommonName: "svc.example", DNSNames: []string{"svc.example"}})

	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.Cert)
	intermediates.AddCert(inter.Cert)
	if _, err := leaf.Cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "svc.example", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("leaf chain failed verification: %v", err)
	}
	if leaf.TLS().Leaf != leaf.Cert {
		t.Fatal("TLS().Leaf was not populated")
	}
	if _, err := tls.X509KeyPair(leaf.PEM, leaf.KeyPEM); err != nil {
		t.Fatalf("leaf PEM/KeyPEM do not form a key pair: %v", err)
	}
}

func TestLeafSpecDefaultsAndEdgeCases(t *testing.T) {
	ca := NewCA(t, "ca")
	anchor := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	wantDefault := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	if got := ca.IssueLeaf(t, LeafSpec{}).Cert.ExtKeyUsage; !slices.Equal(got, wantDefault) {
		t.Fatalf("default EKU = %v, want %v", got, wantDefault)
	}
	if got := ca.IssueLeaf(t, LeafSpec{ExtKeyUsage: []x509.ExtKeyUsage{}}).Cert.ExtKeyUsage; len(got) != 0 {
		t.Fatalf("empty EKU = %v, want none", got)
	}
	if got := NewSelfSignedLeaf(t, LeafSpec{NotBefore: anchor}).Cert.NotAfter; !got.Equal(anchor.Add(time.Hour)) {
		t.Fatalf("NotAfter = %v, want %v", got, anchor.Add(time.Hour))
	}
	if got := NewSelfSignedLeaf(t, LeafSpec{NotAfter: anchor}).Cert.NotBefore; !got.Equal(anchor.Add(-time.Hour)) {
		t.Fatalf("NotBefore = %v, want %v", got, anchor.Add(-time.Hour))
	}
	if got := NewSelfSignedLeaf(t, LeafSpec{Curve: elliptic.P384()}).Key.Curve; got != elliptic.P384() {
		t.Fatalf("curve = %v, want P-384", got)
	}
	fixedKey, _ := NewOperatorKey(t)
	if !ca.IssueLeaf(t, LeafSpec{Key: fixedKey}).Key.Equal(fixedKey) {
		t.Fatal("IssueLeaf did not use the caller's key")
	}
}

func TestWriteLeafAndOperatorKeys(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pub := WriteLeaf(t, dir)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	if cert, err := x509.ParseCertificate(pair.Certificate[0]); err != nil || !pub.Equal(cert.PublicKey) {
		t.Fatalf("WriteLeaf cert mismatch: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "operator.key"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	opPath, opKey, pubPEM := WriteOperatorKey(t, dir)
	if info, err := os.Stat(opPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("operator key stat = %v, %v; want mode 0600", info, err)
	}
	rawKey, err := os.ReadFile(opPath)
	if err != nil {
		t.Fatal(err)
	}
	if parsedKey, err := x509.ParsePKCS8PrivateKey(mustDecodePEM(t, rawKey).Bytes); err != nil || !opKey.Equal(parsedKey) {
		t.Fatalf("written operator key mismatch: %v", err)
	}
	parsedPub, err := x509.ParsePKIXPublicKey(mustDecodePEM(t, pubPEM).Bytes)
	if ecPub, ok := parsedPub.(*ecdsa.PublicKey); err != nil || !ok || !opKey.PublicKey.Equal(ecPub) {
		t.Fatalf("operator public PEM mismatch: %v (%T)", err, parsedPub)
	}
}

func mustDecodePEM(t *testing.T, data []byte) *pem.Block {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("expected PEM block")
	}
	return block
}
