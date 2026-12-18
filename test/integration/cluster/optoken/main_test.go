package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// The header optoken prints must satisfy Trust Authority's server-side check: the
// production Verifier over the pinned public key, bound to method, path, and
// body.
func TestRunProducesAuthorizingHeader(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "operator.key")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	bodyPath := filepath.Join(dir, "body.json")
	body := []byte(`{"digest":"sha256:abc","image":"example.com/img:1"}`)
	if err := os.WriteFile(bodyPath, body, 0o600); err != nil {
		t.Fatal(err)
	}

	header, err := run([]string{"optoken", keyPath, "PUT", "/allowlist/workloads/x", bodyPath})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.HasPrefix(header, "Bearer ") {
		t.Fatalf("header = %q, want a Bearer token", header)
	}

	req, err := http.NewRequest(http.MethodPut, "https://ta/allowlist/workloads/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", header)
	if _, err := (operatorauth.Verifier{Keys: []*ecdsa.PublicKey{&key.PublicKey}}).AuthorizeIssuedAt(req, body); err != nil {
		t.Fatalf("verifier rejected optoken's header: %v", err)
	}

	// The body binding must hold: a tampered body fails server-side.
	if _, err := (operatorauth.Verifier{Keys: []*ecdsa.PublicKey{&key.PublicKey}}).AuthorizeIssuedAt(req, []byte(`{}`)); err == nil {
		t.Fatal("verifier accepted a token against a different body")
	}
}

// A validity argument sets the token's lifetime; one the Verifier's bound
// excludes yields a header the Trust Authority refuses.
func TestRunValidity(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "operator.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	bodyPath := filepath.Join(dir, "body.json")
	if err := os.WriteFile(bodyPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	header, err := run([]string{"optoken", keyPath, "PUT", "/allowlist/workloads/x", bodyPath, "1h"})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	req, err := http.NewRequest(http.MethodPut, "https://ta/allowlist/workloads/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", header)
	if _, err := (operatorauth.Verifier{Keys: []*ecdsa.PublicKey{&key.PublicKey}}).AuthorizeIssuedAt(req, []byte("{}")); err == nil {
		t.Fatal("verifier accepted a token valid for an hour")
	}
	if _, err := run([]string{"optoken", keyPath, "PUT", "/allowlist/workloads/x", bodyPath, "soon"}); err == nil {
		t.Fatal("run accepted a validity that is not a duration")
	}
}

// -audience binds the token to one Trust Authority instance: that instance
// takes it, another refuses it.
func TestRunAudience(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "operator.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	bodyPath := filepath.Join(dir, "body.json")
	if err := os.WriteFile(bodyPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	header, err := run([]string{"optoken", "-audience", "ta-1", keyPath, "PUT", "/allowlist", bodyPath})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	req, err := http.NewRequest(http.MethodPut, "https://ta/allowlist", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", header)
	keys := []*ecdsa.PublicKey{&key.PublicKey}
	if err := (operatorauth.Verifier{Keys: keys, Audience: "ta-1"}).Authorize(req, []byte("{}")); err != nil {
		t.Fatalf("instance ta-1 refused a token for it: %v", err)
	}
	if err := (operatorauth.Verifier{Keys: keys, Audience: "ta-2"}).Authorize(req, []byte("{}")); !errors.Is(err, operatorauth.ErrTokenOtherInstance) {
		t.Fatalf("instance ta-2 on a token for ta-1 = %v, want operatorauth.ErrTokenOtherInstance", err)
	}
}

func TestRunUsage(t *testing.T) {
	if _, err := run([]string{"optoken"}); err == nil {
		t.Fatal("run with no arguments did not fail")
	}
}
