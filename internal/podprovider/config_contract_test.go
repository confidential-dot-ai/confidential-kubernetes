package podprovider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/registrymirror"
)

func TestLoadConfigRefusesUnsafeInputs(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// Every pod CVM's launch document carries the configured mirrors, and an
// invalid mirror stops the provider.
func TestTheProviderCarriesRegistryMirrorsIntoPodDocuments(t *testing.T) {
	t.Parallel()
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

// The provider sends its Cloud bearer token to cloudURL, so it must be https.
func TestValidateRequiresAnHTTPSCloudURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, url string
		valid     bool
	}{
		{"https", "https://cloud.example", true},
		{"https with port and path", "https://cloud.example:8443/api/", true},
		{"empty", "", false},
		{"plain http", "http://cloud.example", false},
		{"no scheme", "cloud.example", false},
		{"no host", "https:///v1", false},
		{"unparseable", "https://cloud example", false},
		{"port only", "https://:8443", false},
		{"user info", "https://user:pass@cloud.example", false},
		{"query", "https://cloud.example?a=1", false},
		{"bare query", "https://cloud.example/?", false},
		{"fragment", "https://cloud.example#frag", false},
		{"bare fragment", "https://cloud.example/#", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			cfg.CloudURL = tc.url
			if err := cfg.validate(); (err == nil) != tc.valid {
				t.Errorf("validate() with cloudURL %q = %v, want valid %v", tc.url, err, tc.valid)
			}
		})
	}
}

func TestLoadConfigTrustsTheCloudCAFile(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"items":[]}`)
	}))
	defer srv.Close()
	serverCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	for _, tc := range []struct {
		name     string
		ca       []byte
		loads    bool
		connects bool
	}{
		{"system roots", nil, true, false},
		{"server CA", serverCA, true, true},
		{"not PEM", []byte("not a certificate"), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			dir := filepath.Dir(cfg.CloudTokenFile)
			cfg.CloudURL = srv.URL
			if tc.ca != nil {
				if err := os.WriteFile(filepath.Join(dir, "cloud-ca.pem"), tc.ca, 0o600); err != nil {
					t.Fatal(err)
				}
				cfg.CloudCAFile = "cloud-ca.pem"
			}
			body, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "config.json")
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadConfig(path)
			if (err == nil) != tc.loads {
				t.Fatalf("LoadConfig(cloudCAFile %q) = %v, want loads %v", cfg.CloudCAFile, err, tc.loads)
			}
			if err != nil {
				return
			}
			err = newCloudClient(loaded).Ping(context.Background())
			if (err == nil) != tc.connects {
				t.Errorf("Ping() with cloudCAFile %q = %v, want connects %v", cfg.CloudCAFile, err, tc.connects)
			}
		})
	}
}

func TestCloudClientRequiresTLS13(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		cas  *x509.CertPool
	}{
		{"system roots", nil},
		{"cloud CA file", x509.NewCertPool()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			cfg.cloudCAs = tc.cas
			got := newCloudClient(cfg).http.Transport.(*http.Transport).TLSClientConfig
			if got == nil || got.MinVersion != tls.VersionTLS13 || got.RootCAs != tc.cas {
				t.Errorf("newCloudClient(%s) TLS config = %+v, want MinVersion TLS 1.3 and the configured roots", tc.name, got)
			}
		})
	}
}
