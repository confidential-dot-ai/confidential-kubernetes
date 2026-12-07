package taattest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func publicKeyPEM(t *testing.T) (*ecdsa.PublicKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &key.PublicKey, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// On a node that pins a chain the router verifies a route manifest only under
// the keys the NRI plugin staged from the verified chain: the policy keys of
// a chain that names them and never an operator key, the launch keys of a
// chain that names none, and nothing before the plugin has verified the
// genesis. A node that pins no chain keeps its launch keys.
func TestRouteKeysFollowTheNodesChain(t *testing.T) {
	operator, operatorPEM := publicKeyPEM(t)
	policy, policyPEM := publicKeyPEM(t)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	launch := write("operator-pubkey", operatorPEM)
	chain := write("ta-chain", []byte("0:ab\n"))
	missing := filepath.Join(dir, "missing")
	for _, tc := range []struct {
		name       string
		chainFile  string
		policyKeys []byte // nil: no file
		want       *ecdsa.PublicKey
	}{
		{name: "no_chain", chainFile: missing, policyKeys: policyPEM, want: operator},
		{name: "chain_not_verified_yet", chainFile: chain},
		{name: "chain_without_policy_keys", chainFile: chain, policyKeys: []byte{}, want: operator},
		{name: "chain_with_policy_keys", chainFile: chain, policyKeys: policyPEM, want: policy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keysFile := filepath.Join(t.TempDir(), "policy-keys")
			if tc.policyKeys != nil {
				if err := os.WriteFile(keysFile, tc.policyKeys, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := routingConfig{launchKeysFile: launch, chainFile: tc.chainFile, policyKeysFile: keysFile}
			source, err := operatorKeySource(cfg, nil, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatalf("operatorKeySource() = %v", err)
			}
			keys, err := source.OperatorKeys(context.Background())
			if tc.want == nil {
				if err == nil {
					t.Fatalf("OperatorKeys() = %d keys before the chain was verified, want an error", len(keys))
				}
				return
			}
			if err != nil || len(keys) != 1 || !keys[0].Equal(tc.want) {
				t.Fatalf("OperatorKeys() = %v, %v; want only the %s key", keys, err, tc.name)
			}
		})
	}
}
