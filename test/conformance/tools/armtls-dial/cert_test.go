package main

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

func TestForeignCALeafChainsToItsOwnCAOnly(t *testing.T) {
	c, err := foreignCALeaf()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Certificate) != 2 {
		t.Fatalf("chain has %d certificates, want leaf and CA", len(c.Certificate))
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(c.Certificate[1])
	if err != nil {
		t.Fatal(err)
	}
	own := x509.NewCertPool()
	own.AddCert(ca)
	opts := x509.VerifyOptions{Roots: own, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if _, err := leaf.Verify(opts); err != nil {
		t.Fatalf("leaf does not chain to its own CA: %v", err)
	}
	opts.Roots = x509.NewCertPool()
	if _, err := leaf.Verify(opts); err == nil {
		t.Fatal("leaf verified against an empty pool")
	}
	if id, err := armtls.SandboxIDFromCert(leaf); err != nil || id != "conformance-foreign-peer" {
		t.Fatalf("SandboxIDFromCert = %q, %v", id, err)
	}
}

func TestSelfSignedWithoutEvidence(t *testing.T) {
	before := time.Now().UTC().Truncate(time.Second)
	c, err := selfSignedCert()
	after := time.Now().UTC().Truncate(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.Leaf.RawIssuer, c.Leaf.RawSubject) {
		t.Fatal("certificate is not self-issued")
	}
	if err := c.Leaf.CheckSignature(c.Leaf.SignatureAlgorithm, c.Leaf.RawTBSCertificate, c.Leaf.Signature); err != nil {
		t.Fatalf("certificate is not self-signed: %v", err)
	}
	if c.Leaf.NotBefore.Before(before.Add(-time.Minute)) || c.Leaf.NotBefore.After(after.Add(-time.Minute)) {
		t.Fatalf("NotBefore = %s, want within [%s, %s]", c.Leaf.NotBefore, before.Add(-time.Minute), after.Add(-time.Minute))
	}
	if c.Leaf.NotAfter.Before(before.Add(24*time.Hour)) || c.Leaf.NotAfter.After(after.Add(24*time.Hour)) {
		t.Fatalf("NotAfter = %s, want within [%s, %s]", c.Leaf.NotAfter, before.Add(24*time.Hour), after.Add(24*time.Hour))
	}
	for _, ext := range c.Leaf.Extensions {
		if ext.Id.Equal(armtls.OIDARMTLSAttestation) {
			t.Fatal("certificate carries an evidence extension")
		}
	}
}
