package collateral

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sitecollateral"
)

// openSiteSnapshot serves one object per name as a signed site snapshot and reads it back.
func openSiteSnapshot(t *testing.T, objects map[string]http.Header) *sitecollateral.Snapshot {
	t.Helper()
	path, _ := serveSite(t, objects)
	snapshot, err := sitecollateral.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

// serveSite serves one object per name as a signed site snapshot and returns its profile.
func serveSite(t *testing.T, objects map[string]http.Header) (string, *httptest.Server) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	manifest := sitecollateral.Manifest{
		Generation: 1,
		Target:     "inventory",
		ExpiresAt:  now.Add(time.Hour),
		Objects:    make(map[string]sitecollateral.Object),
	}
	served := make(map[string][]byte)
	for name, header := range objects {
		body := []byte("body of " + name)
		digest := fmt.Sprintf("%x", sha256.Sum256(body))
		manifest.Objects[name] = sitecollateral.Object{
			SHA256: digest,
			Header: header,
		}
		served["/objects/"+digest] = body
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	selection := sitecollateral.Selection{
		Generation: manifest.Generation,
		SHA256:     fmt.Sprintf("%x", sha256.Sum256(raw)),
	}
	served["/snapshots/"+selection.SHA256+".json"] = raw
	served["/snapshots/"+selection.SHA256+".sig"] = ed25519.Sign(key, raw)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/active" {
			w.Header().Set("X-C8s-Challenge", r.Header.Get("X-C8s-Challenge"))
			w.Header().Set("X-C8s-Time", now.Format(time.RFC3339Nano))
			_ = json.NewEncoder(w).Encode(selection)
			return
		}
		body, ok := served[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	profile, err := json.Marshal(sitecollateral.Profile{
		Origin:         server.URL,
		TLSCertificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
		MediaPublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
		Target:         manifest.Target,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, profile, 0600); err != nil {
		t.Fatal(err)
	}
	return path, server
}

// TestSelectedTDXPrintsTheSelectionOrExitsUnavailable runs the helper as the measured verifier does.
func TestSelectedTDXPrintsTheSelectionOrExitsUnavailable(t *testing.T) {
	chain := func(header string) http.Header {
		return http.Header{header: {"issuer%20chain"}}
	}
	profile, server := serveSite(t, map[string]http.Header{
		pcs.TcbInfoURL("00a06d080000"): chain("Tcb-Info-Issuer-Chain"),
		pcs.QeIdentityURL():            chain("Sgx-Enclave-Identity-Issuer-Chain"),
		pcs.PckCrlURL("platform"):      chain("Sgx-Pck-Crl-Issuer-Chain"),
		rootCRLURL:                     nil,
	})
	run := func() ([]byte, error) {
		var out bytes.Buffer
		cmd := selectedTDX()
		cmd.SilenceUsage = true // as the c8s root command sets it
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{profile})
		err := cmd.ExecuteContext(t.Context())
		return out.Bytes(), err
	}

	printed, err := run()
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(printed, &fields); err != nil {
		t.Fatal(err)
	}
	want := []string{"expires_at", "generation", "objects", "sha256", "time"}
	if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, want) {
		t.Fatalf("printed fields %v, want %v", got, want)
	}

	server.Close()
	printed, err = run()
	var status *cmdsutil.ExitStatusError
	if !errors.As(err, &status) || status.Status != 3 {
		t.Fatalf("an unreachable site: %v, want exit status 3", err)
	}
	if len(printed) != 0 {
		t.Fatalf("printed %q without a selection", printed)
	}
}

func TestIntelObjects(t *testing.T) {
	chain := func(header string) http.Header {
		return http.Header{header: {"issuer%20chain"}}
	}
	tcbInfo := pcs.TcbInfoURL("00a06d080000")
	otherTCBInfo := pcs.TcbInfoURL("b0c06f000000")
	qeIdentity := pcs.QeIdentityURL()
	pckCRL := pcs.PckCrlURL("platform")

	t.Run("four responses in URL order with decoded issuer chains", func(t *testing.T) {
		selection, err := intelObjects(openSiteSnapshot(t, map[string]http.Header{
			tcbInfo:    chain("Tcb-Info-Issuer-Chain"),
			qeIdentity: chain("Sgx-Enclave-Identity-Issuer-Chain"),
			pckCRL:     chain("Sgx-Pck-Crl-Issuer-Chain"),
			rootCRLURL: nil,
		}))
		if err != nil {
			t.Fatal(err)
		}
		sorted := slices.IsSortedFunc(selection.Objects, func(a, b selectedObject) int {
			return strings.Compare(a.URL, b.URL)
		})
		if len(selection.Objects) != intelObjectCount || !sorted {
			t.Fatalf("got %d objects, sorted=%t", len(selection.Objects), sorted)
		}
		for _, object := range selection.Objects {
			wantChain := "issuer chain"
			if object.URL == rootCRLURL {
				wantChain = ""
			}
			if object.IssuerChain != wantChain || string(object.Body) != "body of "+object.URL {
				t.Errorf("%s: issuer chain %q, body %q", object.URL, object.IssuerChain, object.Body)
			}
		}
	})

	t.Run("two responses for one Intel object", func(t *testing.T) {
		_, err := intelObjects(openSiteSnapshot(t, map[string]http.Header{
			tcbInfo:      chain("Tcb-Info-Issuer-Chain"),
			otherTCBInfo: chain("Tcb-Info-Issuer-Chain"),
			qeIdentity:   chain("Sgx-Enclave-Identity-Issuer-Chain"),
			pckCRL:       chain("Sgx-Pck-Crl-Issuer-Chain"),
		}))
		if err == nil || !strings.Contains(err.Error(), "multiple responses") {
			t.Fatalf("got %v, want multiple responses", err)
		}
	})

	t.Run("a response without its issuer chain", func(t *testing.T) {
		_, err := intelObjects(openSiteSnapshot(t, map[string]http.Header{
			tcbInfo:    nil,
			qeIdentity: chain("Sgx-Enclave-Identity-Issuer-Chain"),
			pckCRL:     chain("Sgx-Pck-Crl-Issuer-Chain"),
			rootCRLURL: nil,
		}))
		if err == nil || !strings.Contains(err.Error(), "requires one") {
			t.Fatalf("got %v, want requires one", err)
		}
	})
}
