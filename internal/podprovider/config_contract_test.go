package podprovider

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/registrymirror"
)

func TestLoadConfigRefusesUnsafeInputs(t *testing.T) {
	for _, kind := range []string{"invalid-key", "wrong-curve", "unbound-ta-policy"} {
		t.Run(kind, func(t *testing.T) {
			cfg := fixtureConfig(t)
			path := filepath.Join(filepath.Dir(cfg.CloudTokenFile), "config.json")
			target := ""
			var data []byte
			switch kind {
			case "invalid-key":
				target = cfg.LaunchKeyFile
				data = []byte("not a key")
			case "wrong-curve":
				key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				der, err := x509.MarshalECPrivateKey(key)
				if err != nil {
					t.Fatal(err)
				}
				target = cfg.LaunchKeyFile
				data = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
			case "unbound-ta-policy":
				target, data = cfg.TAImagePolicyFile, providerTAPolicy(t, nil)
			}
			if target != "" {
				if err := os.WriteFile(target, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			body, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfig(path); err == nil {
				t.Fatal("unsafe/incomplete configuration accepted")
			}
		})
	}
}

func TestConfigurationBoundsAndDefaults(t *testing.T) {
	for _, seconds := range []int64{-1, 0, 29, 30, 600, 86400, 86401} {
		cfg := fixtureConfig(t)
		cfg.VerificationTimeoutSeconds = seconds
		err := cfg.validate()
		valid := seconds == 0 || seconds >= 30 && seconds <= 86400
		if (err == nil) != valid {
			t.Fatalf("timeout %d: %v", seconds, err)
		}
		if seconds == 0 && cfg.VerificationTimeoutSeconds != 600 {
			t.Fatal("missing default")
		}
	}
	base := fixtureConfig(t)
	base.ReservedMemoryMiB = 0
	base.PublicIP = ""
	base.CloudURL += "/"
	if err := base.validate(); err != nil {
		t.Fatal(err)
	}
	if base.ReservedMemoryMiB != 1024 || base.PublicIP != "shared" || strings.HasSuffix(base.CloudURL, "/") {
		t.Fatal("documented defaults not applied")
	}
	// The ID becomes a label value on the Node and on every record.
	for _, id := range []string{"", "cloud/pods", "cloud pods", strings.Repeat("a", 64)} {
		named := fixtureConfig(t)
		named.ProviderID = id
		if err := named.validate(); err == nil {
			t.Fatalf("provider ID %q was accepted", id)
		}
	}
}

// The provider pins every pod CVM to the Trust Authority replica set's chain it names,
// and refuses a pin that is not one.
func TestTheProviderPinsPodsToTheCDSChain(t *testing.T) {
	for chain, valid := range map[string]bool{"0:" + strings.Repeat("ab", 32): true, "not-a-pin": false} {
		cfg := fixtureConfig(t)
		cfg.CDSChain = chain
		path := filepath.Join(filepath.Dir(cfg.CloudTokenFile), "config.json")
		body, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadConfig(path)
		if (err == nil) != valid {
			t.Fatalf("chain %q: %v", chain, err)
		}
		if valid && loaded.ta.Chain != chain {
			t.Fatalf("pod documents pin chain %q, want %q", loaded.ta.Chain, chain)
		}
	}
}

// Every pod CVM's launch document carries the configured time servers, and an
// invalid one stops the provider.
func TestTheProviderCarriesTimeServersIntoPodDocuments(t *testing.T) {
	for server, valid := range map[string]bool{"10.0.0.10": true, "127.0.0.1": false} {
		cfg := fixtureConfig(t)
		cfg.TimeServers = []string{server}
		path := filepath.Join(filepath.Dir(cfg.CloudTokenFile), "config.json")
		body, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadConfig(path)
		if (err == nil) != valid {
			t.Fatalf("time server %q: %v", server, err)
		}
		if valid && !slices.Equal(loaded.document("pod-a").TimeServers, cfg.TimeServers) {
			t.Fatalf("pod document time servers = %q, want %q", loaded.document("pod-a").TimeServers, cfg.TimeServers)
		}
	}
}

// Every pod CVM's launch document carries the configured mirrors, and an
// invalid mirror stops the provider.
func TestTheProviderCarriesRegistryMirrorsIntoPodDocuments(t *testing.T) {
	for endpoint, valid := range map[string]bool{"https://10.0.0.10:5000/v2/ghcr.io": true, "ftp://10.0.0.10:5000": false} {
		cfg := fixtureConfig(t)
		cfg.RegistryMirrors = []registrymirror.Mirror{{Registry: "ghcr.io", Endpoint: endpoint}}
		path := filepath.Join(filepath.Dir(cfg.CloudTokenFile), "config.json")
		body, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadConfig(path)
		if (err == nil) != valid {
			t.Fatalf("endpoint %q: %v", endpoint, err)
		}
		if valid && !slices.Equal(loaded.document("pod-a").RegistryMirrors, cfg.RegistryMirrors) {
			t.Fatalf("pod document mirrors = %+v, want %+v", loaded.document("pod-a").RegistryMirrors, cfg.RegistryMirrors)
		}
	}
}
