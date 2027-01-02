package cdschain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func publicPEM(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestParseKeys(t *testing.T) {
	a, b := publicPEM(t, elliptic.P256()), publicPEM(t, elliptic.P256())
	for _, tc := range []struct {
		name   string
		bundle string
		keys   int
	}{
		{
			name:   "one key",
			bundle: a,
			keys:   1,
		},
		{
			name:   "two keys with whitespace",
			bundle: "\n" + a + "\n\n" + b + "  \n",
			keys:   2,
		},
		{
			name:   "P-384 key",
			bundle: a + publicPEM(t, elliptic.P384()),
		},
		{
			name: "empty",
		},
		{
			name:   "text before a block",
			bundle: "keys:\n" + a,
		},
		{
			name:   "text after a block",
			bundle: a + "end",
		},
		{
			name:   "other block type",
			bundle: strings.ReplaceAll(a, "PUBLIC KEY", "EC PUBLIC KEY"),
		},
		{
			name:   "block headers",
			bundle: strings.Replace(a, "-----\n", "-----\nProc-Type: 4,ENCRYPTED\n\n", 1),
		},
		{
			name:   "malformed BEGIN line before a block",
			bundle: "-----BEGIN junk\n" + a,
		},
		{
			name:   "block of bad base64 before a block",
			bundle: "-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----\n" + a,
		},
		{
			name:   "block without END before a block",
			bundle: "-----BEGIN PUBLIC KEY-----\nAAAA\n" + a,
		},
		{
			name:   "END of another type before a block",
			bundle: strings.Replace(a, "-----END PUBLIC KEY-----", "-----END OTHER KEY-----", 1) + b,
		},
		{
			name:   "text after the END dashes before a block",
			bundle: strings.Replace(a, "-----END PUBLIC KEY-----", "-----END PUBLIC KEY-----junk", 1) + b,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys, err := ParseKeys([]byte(tc.bundle))
			if len(keys) != tc.keys || (tc.keys == 0) != (err != nil) {
				t.Errorf("ParseKeys(%q) = %d keys, %v; want %d keys", tc.bundle, len(keys), err, tc.keys)
			}
		})
	}
}

func TestParsePin(t *testing.T) {
	bundle := publicPEM(t, elliptic.P256())
	pin, err := NewPin("lane", []byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParsePolicyPin(pin.String()); err != nil || got != pin {
		t.Errorf("ParsePolicyPin(%q) = %v, %v; want %v", pin, got, err, pin)
	}
	digest := pin.String()[len("lane:"):]
	for _, s := range []string{
		"lane",
		"lane:" + strings.ToUpper(digest),
		"lane:" + digest[2:],
		"Lane:" + digest,
		"-lane:" + digest,
		":" + digest,
	} {
		if _, err := ParsePolicyPin(s); err == nil {
			t.Errorf("ParsePolicyPin(%q) succeeded", s)
		}
	}
	if _, err := NewPin("lane", []byte(publicPEM(t, elliptic.P384()))); err == nil {
		t.Error("NewPin pinned a P-384 key")
	}
	for _, cluster := range []string{"la_ne", "Lane", "lane-", strings.Repeat("a", 64)} {
		if _, err := NewPin(cluster, []byte(bundle)); err == nil {
			t.Errorf("NewPin(%q) pinned a cluster name that is no RFC 1123 label", cluster)
		}
	}
	for _, cluster := range []string{"a", "z09-a", strings.Repeat("z", 63)} {
		if _, err := NewPin(cluster, []byte(bundle)); err != nil {
			t.Errorf("NewPin(%q) = %v; want a pin", cluster, err)
		}
	}
}

func TestParseCAKey(t *testing.T) {
	ca := publicPEM(t, elliptic.P384())
	if _, err := ParseCAKey([]byte(ca)); err != nil {
		t.Fatalf("ParseCAKey(%q) = %v", ca, err)
	}
	for _, data := range []string{
		"mesh CA\n" + ca,
		ca + "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"-----BEGIN junk\n" + ca,
		ca + ca,
	} {
		if _, err := ParseCAKey([]byte(data)); err == nil {
			t.Errorf("ParseCAKey(%q) succeeded", data)
		}
	}
}
