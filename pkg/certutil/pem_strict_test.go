package certutil

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func TestParsePEMCertificatesStrict(t *testing.T) {
	_, der1 := selfSigned(t, "one", time.Now().Add(time.Hour))
	_, der2 := selfSigned(t, "two", time.Now().Add(time.Hour))
	pem1 := string(EncodeCertPEM(der1))
	pem2 := string(EncodeCertPEM(der2))
	crlf1 := strings.ReplaceAll(pem1, "\n", "\r\n")
	certWithHeaders := string(pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   der1,
	}))
	keyBlock := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")}))
	badDER := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-der")}))

	t.Run("accepts single cert with surrounding blank lines", func(t *testing.T) {
		raw := []byte(" \t\r\n" + crlf1 + " \n\t")
		certs, err := ParsePEMCertificatesStrict(raw)
		if err != nil {
			t.Fatalf("ParsePEMCertificatesStrict: %v", err)
		}
		if len(certs) != 1 || !bytes.Equal(certs[0].Raw, der1) {
			t.Fatalf("got %d certs, want [one]", len(certs))
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			t.Fatal("accepted raw PEM does not load into x509.CertPool")
		}
	})

	t.Run("accepts multiple certs separated by ASCII whitespace", func(t *testing.T) {
		certs, err := ParsePEMCertificatesStrict([]byte(" " + pem1 + "\n\t " + pem2))
		if err != nil {
			t.Fatalf("ParsePEMCertificatesStrict: %v", err)
		}
		if len(certs) != 2 || !bytes.Equal(certs[0].Raw, der1) || !bytes.Equal(certs[1].Raw, der2) {
			t.Fatalf("got %d certs, want [one, two]", len(certs))
		}
	})

	rejects := []struct {
		name    string
		input   string
		wantErr string
	}{
		{"empty", "", "at least one CERTIFICATE"},
		{"whitespace only", " \t\r\n ", "at least one CERTIFICATE"},
		{"unicode leading whitespace", "\u00a0" + pem1, "outside PEM blocks"},
		{"unicode trailing whitespace", pem1 + "\u00a0", "outside PEM blocks"},
		{"leading text", "subject=one\n" + pem1, "outside PEM blocks"},
		{"interleaved text", pem1 + "between\n" + pem2, "outside PEM blocks"},
		{"trailing text", pem1 + "trailing\n", "outside PEM blocks"},
		{"unclosed block", "-----BEGIN CERTIFICATE-----\nAAAA\n", "malformed PEM block"},
		{"trailing text on END line", strings.Replace(pem1, "-----END CERTIFICATE-----", "-----END CERTIFICATE-----extra", 1), "malformed PEM block"},
		{"malformed block before valid cert", "-----BEGIN CERTIFICATE-----\n!!\n" + pem1, "malformed PEM block"},
		{"malformed closed block before valid cert", "-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n" + pem1, "malformed PEM block"},
		{"malformed block after valid cert", pem1 + "-----BEGIN CERTIFICATE-----\n!!\n", "malformed PEM block"},
		{"wrong block type", pem1 + keyBlock, "not a CERTIFICATE"},
		{"PEM headers", certWithHeaders, "headers"},
		{"invalid DER first cert", badDER, "certificate 0"},
		{"invalid DER second cert", pem1 + badDER, "certificate 1"},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePEMCertificatesStrict([]byte(tc.input))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParsePEMCertificatesStrict = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseCertificatePEMStrict(t *testing.T) {
	_, der1 := selfSigned(t, "one", time.Now().Add(time.Hour))
	_, der2 := selfSigned(t, "two", time.Now().Add(time.Hour))
	pem1 := string(EncodeCertPEM(der1))
	pem2 := string(EncodeCertPEM(der2))
	crlf1 := strings.ReplaceAll(pem1, "\n", "\r\n")
	certWithHeaders := string(pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   der1,
	}))
	pubBlock := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der1}))
	badDER := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-der")}))

	t.Run("accepts single cert with surrounding blank lines and CRLF", func(t *testing.T) {
		raw := []byte("\r\n\t \n" + crlf1 + " \n")
		cert, err := ParseCertificatePEMStrict(raw)
		if err != nil {
			t.Fatalf("ParseCertificatePEMStrict: %v", err)
		}
		if !bytes.Equal(cert.Raw, der1) {
			t.Fatal("parsed DER differs from input")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			t.Fatal("accepted raw PEM does not load into x509.CertPool")
		}
	})

	rejects := []struct {
		name    string
		input   string
		wantErr string
	}{
		{"empty", "", "must hold a PEM block"},
		{"whitespace only", " \t\r\n", "must hold a PEM block"},
		{"unicode leading whitespace", "\u00a0" + pem1, "nothing before it"},
		{"unicode trailing whitespace", pem1 + "\u00a0", "nothing after it"},
		{"indented BEGIN line", " " + pem1, "nothing before it"},
		{"tab-indented BEGIN line after newline", "\n\t" + pem1, "nothing before it"},
		{"leading text", "issuer=test\n" + pem1, "nothing before it"},
		{"trailing text", pem1 + "trailing\n", "exactly one PEM block"},
		{"two certificates", pem1 + pem2, "exactly one PEM block"},
		{"unclosed block", "-----BEGIN CERTIFICATE-----\nAAAA\n", "malformed PEM block"},
		{"malformed block before valid cert", "-----BEGIN CERTIFICATE-----\n!!\n" + pem1, "malformed PEM block"},
		{"malformed closed block before valid cert", "-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n" + pem1, "malformed PEM block"},
		{"wrong block type", pubBlock, "must be a PEM CERTIFICATE block"},
		{"PEM headers", certWithHeaders, "must carry no PEM headers"},
		{"invalid DER", badDER, "X.509"},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCertificatePEMStrict([]byte(tc.input))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParseCertificatePEMStrict = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestDecodePEMBlockStrict(t *testing.T) {
	key := newKey(t)
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	block, err := DecodePEMBlockStrict(pubPEM, "PUBLIC KEY")
	if err != nil {
		t.Fatalf("DecodePEMBlockStrict: %v", err)
	}
	if block.Type != "PUBLIC KEY" || !bytes.Equal(block.Bytes, pubDER) {
		t.Fatalf("decoded block type=%q len=%d, want PUBLIC KEY len=%d", block.Type, len(block.Bytes), len(pubDER))
	}

	if _, err := DecodePEMBlockStrict(pubPEM, "CERTIFICATE"); err == nil {
		t.Fatal("accepted wrong block type")
	}
	if _, err := DecodePEMBlockStrict(append([]byte("lead\n"), pubPEM...), "PUBLIC KEY"); err == nil {
		t.Fatal("accepted leading text")
	}
	if _, err := DecodePEMBlockStrict(append(bytes.Clone(pubPEM), pubPEM...), "PUBLIC KEY"); err == nil {
		t.Fatal("accepted second block")
	}
}
