// Package certtest mints test certificates and keys using only the Go standard library.
package certtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// CA holds a test certificate authority and its encoded forms.
type CA struct {
	Cert   *x509.Certificate
	Key    *ecdsa.PrivateKey
	DER    []byte
	PEM    []byte
	parent *CA
}

// Leaf holds a test leaf certificate, its key, and their encoded forms.
type Leaf struct {
	Cert   *x509.Certificate
	Key    *ecdsa.PrivateKey
	DER    []byte
	PEM    []byte
	KeyPEM []byte
}

// TLS returns the leaf as a tls.Certificate with Leaf populated.
func (l *Leaf) TLS() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{l.DER}, PrivateKey: l.Key, Leaf: l.Cert}
}

// LeafSpec configures a test leaf; omitted bounds default to [now-1h, now+1h] (or 1h from a single set bound), and nil ExtKeyUsage defaults to serverAuth and clientAuth.
type LeafSpec struct {
	CommonName      string
	Key             *ecdsa.PrivateKey
	Curve           elliptic.Curve
	NotBefore       time.Time
	NotAfter        time.Time
	ExtKeyUsage     []x509.ExtKeyUsage
	DNSNames        []string
	ExtraExtensions []pkix.Extension
}

// NewCA mints a self-signed P-256 CA valid for one hour around now.
func NewCA(t testing.TB, cn string) *CA {
	t.Helper()
	now := time.Now()
	return NewCAWithValidity(t, cn, now.Add(-time.Hour), now.Add(time.Hour))
}

// NewCAWithValidity mints a self-signed P-256 CA for the given validity window.
func NewCAWithValidity(t testing.TB, cn string, notBefore, notAfter time.Time) *CA {
	t.Helper()
	return signCA(t, nil, newECKey(t, elliptic.P256()), caSpec{cn: cn, notBefore: notBefore, notAfter: notAfter})
}

// Renew re-signs ca under its existing key and issuer for a new validity window.
func (ca *CA) Renew(t testing.TB, notBefore, notAfter time.Time) *CA {
	t.Helper()
	return signCA(t, ca.parent, ca.Key, caSpec{cn: ca.Cert.Subject.CommonName, notBefore: notBefore, notAfter: notAfter, extKeyUsage: ca.Cert.ExtKeyUsage})
}

// IssueIntermediate signs a P-256 intermediate CA under ca.
func (ca *CA) IssueIntermediate(t testing.TB, cn string, extKeyUsage ...x509.ExtKeyUsage) *CA {
	t.Helper()
	now := time.Now()
	return signCA(t, ca, newECKey(t, elliptic.P256()), caSpec{cn: cn, notBefore: now.Add(-time.Hour), notAfter: now.Add(time.Hour), extKeyUsage: extKeyUsage})
}

// IssueLeaf signs a leaf certificate under ca using spec.
func (ca *CA) IssueLeaf(t testing.TB, spec LeafSpec) *Leaf {
	t.Helper()
	return signLeaf(t, ca, spec)
}

// NewSelfSignedLeaf mints a self-signed leaf certificate using spec.
func NewSelfSignedLeaf(t testing.TB, spec LeafSpec) *Leaf {
	t.Helper()
	return signLeaf(t, nil, spec)
}

// PEMCerts renders DER certificates as a concatenated PEM bundle.
func PEMCerts(ders ...[]byte) []byte {
	var buf bytes.Buffer
	for _, der := range ders {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return buf.Bytes()
}

// WriteLeaf writes a self-signed leaf certificate and key to dir as tls.crt and tls.key.
func WriteLeaf(t testing.TB, dir string) (certPath, keyPath string, pub *ecdsa.PublicKey) {
	t.Helper()
	leaf := NewSelfSignedLeaf(t, LeafSpec{CommonName: "workload"})
	certPath, keyPath = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePrivateFile(t, certPath, leaf.PEM)
	writePrivateFile(t, keyPath, leaf.KeyPEM)
	return certPath, keyPath, &leaf.Key.PublicKey
}

// MarshalECPublicKeyPEM encodes pub as a PKIX PUBLIC KEY PEM block.
func MarshalECPublicKeyPEM(t testing.TB, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// NewOperatorKey mints a P-256 operator key and returns it with its PKIX public key PEM.
func NewOperatorKey(t testing.TB) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key := newECKey(t, elliptic.P256())
	return key, MarshalECPublicKeyPEM(t, &key.PublicKey)
}

// WriteOperatorKey mints a P-256 operator key, writes it to dir/operator.key, and returns its path, key, and public PEM.
func WriteOperatorKey(t testing.TB, dir string) (keyPath string, key *ecdsa.PrivateKey, pubPEM []byte) {
	t.Helper()
	key, pubPEM = NewOperatorKey(t)
	keyPath = filepath.Join(dir, "operator.key")
	WritePrivateKey(t, keyPath, key)
	return keyPath, key, pubPEM
}

// WritePrivateKey writes key as a PKCS#8 PRIVATE KEY PEM file at path with mode 0600.
func WritePrivateKey(t testing.TB, path string, key *ecdsa.PrivateKey) {
	t.Helper()
	writePrivateFile(t, path, marshalPrivateKeyPEM(t, key))
}

type caSpec struct {
	cn          string
	notBefore   time.Time
	notAfter    time.Time
	extKeyUsage []x509.ExtKeyUsage
}

func signCA(t testing.TB, parent *CA, key *ecdsa.PrivateKey, spec caSpec) *CA {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          newSerial(t),
		Subject:               pkix.Name{CommonName: spec.cn},
		NotBefore:             spec.notBefore,
		NotAfter:              spec.notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           spec.extKeyUsage,
	}
	der, cert := signCert(t, parent, tmpl, key)
	return &CA{Cert: cert, Key: key, DER: der, PEM: PEMCerts(der), parent: parent}
}

func signLeaf(t testing.TB, parent *CA, spec LeafSpec) *Leaf {
	t.Helper()
	key := leafKey(t, spec)
	notBefore, notAfter := resolveValidityWindow(spec.NotBefore, spec.NotAfter)
	usages := spec.ExtKeyUsage
	if usages == nil {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber:    newSerial(t),
		Subject:         pkix.Name{CommonName: spec.CommonName},
		NotBefore:       notBefore,
		NotAfter:        notAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     usages,
		DNSNames:        spec.DNSNames,
		ExtraExtensions: spec.ExtraExtensions,
	}
	der, cert := signCert(t, parent, tmpl, key)
	return &Leaf{Cert: cert, Key: key, DER: der, PEM: PEMCerts(der), KeyPEM: marshalPrivateKeyPEM(t, key)}
}

func leafKey(t testing.TB, spec LeafSpec) *ecdsa.PrivateKey {
	t.Helper()
	switch {
	case spec.Key != nil && spec.Curve != nil:
		t.Fatal("certtest: LeafSpec cannot set both Key and Curve")
	case spec.Key != nil:
		return spec.Key
	case spec.Curve != nil:
		return newECKey(t, spec.Curve)
	}
	return newECKey(t, elliptic.P256())
}

func resolveValidityWindow(notBefore, notAfter time.Time) (time.Time, time.Time) {
	switch {
	case notBefore.IsZero() && notAfter.IsZero():
		now := time.Now()
		return now.Add(-time.Hour), now.Add(time.Hour)
	case notBefore.IsZero():
		return notAfter.Add(-time.Hour), notAfter
	case notAfter.IsZero():
		return notBefore, notBefore.Add(time.Hour)
	default:
		return notBefore, notAfter
	}
}

func signCert(t testing.TB, parent *CA, tmpl *x509.Certificate, key *ecdsa.PrivateKey) ([]byte, *x509.Certificate) {
	t.Helper()
	issuerCert, issuerKey := tmpl, key
	if parent != nil {
		issuerCert, issuerKey = parent.Cert, parent.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, cert
}

func newSerial(t testing.TB) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	return n.Add(n, big.NewInt(1))
}

func newECKey(t testing.TB, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func marshalPrivateKeyPEM(t testing.TB, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func writePrivateFile(t testing.TB, path string, data []byte) {
	t.Helper()
	_ = os.Remove(path)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
