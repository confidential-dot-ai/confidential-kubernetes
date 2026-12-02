package registrymirror

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testCA is a PEM self-signed CA certificate.
func testCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mirror CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestValidate(t *testing.T) {
	ca := testCA(t)
	valid := []Mirror{
		{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000/v2/ghcr.io", CACertificate: ca},
		{Registry: "registry.example:5443", Endpoint: "https://mirror.example:443"},
		{Registry: "port.example:1", Endpoint: "https://10.0.0.10:1"},
		{Registry: "bundle.example", Endpoint: "https://10.0.0.10:5000", CACertificate: ca + "\n" + ca},
		{Registry: "limit.example", Endpoint: "https://10.0.0.10:5000", CACertificate: ca + strings.Repeat("\n", MaxCACertificateSize-len(ca))},
		{Registry: strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61), Endpoint: "https://10.0.0.10:5000"},
	}
	if err := Validate("registryMirrors", valid); err != nil {
		t.Fatalf("valid mirrors refused: %v", err)
	}
	full := make([]Mirror, MaxMirrors+1)
	for i := range full {
		full[i] = Mirror{Registry: "r" + strings.Repeat("x", i) + ".example", Endpoint: "https://10.0.0.10:5000"}
	}
	if err := Validate("registryMirrors", full[:MaxMirrors]); err != nil {
		t.Fatalf("%d mirrors refused: %v", MaxMirrors, err)
	}

	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("k")}))
	for name, mirrors := range map[string][]Mirror{
		"scheme":          {{Registry: "ghcr.io", Endpoint: "ftp://10.0.0.10:5000"}},
		"plain http":      {{Registry: "ghcr.io", Endpoint: "http://10.0.0.10:5000"}},
		"no port":         {{Registry: "ghcr.io", Endpoint: "https://10.0.0.10"}},
		"port zero":       {{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:0"}},
		"userinfo":        {{Registry: "ghcr.io", Endpoint: "https://u:p@10.0.0.10:5000"}},
		"query":           {{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000/v2?x=1"}},
		"path":            {{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000/v2/\"x"}},
		"registry case":   {{Registry: "GHCR.io", Endpoint: "https://10.0.0.10:5000"}},
		"registry port":   {{Registry: "ghcr.io:0443", Endpoint: "https://10.0.0.10:5000"}},
		"registry _":      {{Registry: "_default", Endpoint: "https://10.0.0.10:5000"}},
		"registry long":   {{Registry: strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62), Endpoint: "https://10.0.0.10:5000"}},
		"duplicate":       {valid[0], valid[0]},
		"too many":        full,
		"loopback mirror": {{Registry: "ghcr.io", Endpoint: "https://127.0.0.1:5000"}},
		"link-local":      {{Registry: "ghcr.io", Endpoint: "https://169.254.169.254:443"}},
		"IPv6":            {{Registry: "ghcr.io", Endpoint: "https://[2001:db8::1]:443"}},
		"CA not PEM":      {{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000", CACertificate: "not a certificate"}},
		"CA with text":    {{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000", CACertificate: ca + "trailing"}},
		"CA with key":     {{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000", CACertificate: ca + key}},
		"CA too large":    {{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000", CACertificate: ca + strings.Repeat("\n", MaxCACertificateSize-len(ca)+1)}},
	} {
		if err := Validate("registryMirrors", mirrors); err == nil {
			t.Errorf("%s: accepted %+v", name, mirrors)
		}
	}
}

func TestParseFlags(t *testing.T) {
	ca := testCA(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte(ca), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ParseFlags([]string{"ghcr.io=https://10.0.0.10:5000", "docker.io=https://10.0.0.10:5001"}, []string{"ghcr.io=" + path})
	if err != nil {
		t.Fatal(err)
	}
	want := []Mirror{
		{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000", CACertificate: ca},
		{Registry: "docker.io", Endpoint: "https://10.0.0.10:5001"},
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("ParseFlags = %+v, want %+v", got, want)
	}
	for name, cas := range map[string][]string{
		"no =":         {path},
		"unknown":      {"quay.io=" + path},
		"twice":        {"ghcr.io=" + path, "ghcr.io=" + path},
		"missing file": {"ghcr.io=" + path + ".absent"},
	} {
		if _, err := ParseFlags([]string{"ghcr.io=https://10.0.0.10:5000"}, cas); err == nil {
			t.Errorf("%s: accepted %v", name, cas)
		}
	}
}

func TestWriteAndClear(t *testing.T) {
	root := t.TempDir()
	ca := testCA(t)
	err := Write(root, []Mirror{
		{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000/v2/ghcr.io", CACertificate: ca},
		{Registry: "docker.io", Endpoint: "https://10.0.0.10:5000"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for registry, want := range map[string]string{
		"ghcr.io":   "[host.\"https://10.0.0.10:5000/v2/ghcr.io\"]\n  capabilities = [\"pull\", \"resolve\"]\n  ca = \"ca.crt\"\n  override_path = true\n",
		"docker.io": "[host.\"https://10.0.0.10:5000\"]\n  capabilities = [\"pull\", \"resolve\"]\n",
	} {
		got, err := os.ReadFile(filepath.Join(root, Dir, registry, "hosts.toml"))
		if err != nil || string(got) != want {
			t.Errorf("%s hosts.toml = %q, %v; want %q", registry, got, err, want)
		}
	}
	if got, err := os.ReadFile(filepath.Join(root, Dir, "ghcr.io", "ca.crt")); err != nil || string(got) != ca {
		t.Errorf("ghcr.io ca.crt = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(root, Dir, "docker.io", "ca.crt")); !os.IsNotExist(err) {
		t.Errorf("docker.io has a CA it was not given: %v", err)
	}
	if err := Clear(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, Dir)); !os.IsNotExist(err) {
		t.Errorf("Clear left %s: %v", Dir, err)
	}
	if err := Clear(root); err != nil {
		t.Errorf("Clear without mirrors: %v", err)
	}
}
