package collateral

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sitecollateral"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

const tcbInfoName = "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00a06d080000"

// issuerChainValue returns a percent-encoded one-certificate chain and its expiry.
func issuerChainValue(t *testing.T) (string, time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	template := certutil.NewCATemplate(big.NewInt(1), "issuer", notAfter)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})
	return url.QueryEscape(string(chain)), notAfter
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCaptureRecordsIntelResponses(t *testing.T) {
	chain, notAfter := issuerChainValue(t)
	status := http.StatusOK
	client := &http.Client{
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: status,
				Status:     http.StatusText(status),
				Header: http.Header{
					"Tcb-Info-Issuer-Chain": {chain},
					"Request-Id":            {"unrelated"},
				},
				Body: io.NopCloser(strings.NewReader("body of " + r.URL.Path)),
			}, nil
		}),
	}
	var responses intelResponses
	fetch := &capture{
		ctx:       t.Context(),
		client:    client,
		responses: &responses,
	}
	for range 2 {
		header, body, err := fetch.Get(tcbInfoName)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != "body of /tdx/certification/v4/tcb" || len(header) != 1 || header["Tcb-Info-Issuer-Chain"][0] != chain {
			t.Fatalf("got body %q and headers %v", body, header)
		}
	}
	if len(responses.responses) != 1 || !responses.issuerDeadline.Equal(notAfter) {
		t.Fatalf("recorded %d responses with issuer deadline %s, want 1 and %s", len(responses.responses), responses.issuerDeadline, notAfter)
	}
	if _, body, err := responses.Get(tcbInfoName); err != nil || string(body) != "body of /tdx/certification/v4/tcb" {
		t.Fatalf("recorded response: %q, %v", body, err)
	}
	if _, _, err := responses.Get("https://api.trustedservices.intel.com/unrecorded"); err == nil || !strings.Contains(err.Error(), "candidate lacks") {
		t.Fatalf("unrecorded response: %v", err)
	}
	for _, refused := range []string{
		"https://example.com/tcb",
		"http://api.trustedservices.intel.com/tcb",
		"https://user@api.trustedservices.intel.com/tcb",
	} {
		if _, _, err := fetch.Get(refused); err == nil || !strings.Contains(err.Error(), "unexpected Intel object origin") {
			t.Errorf("%s: %v, want an origin refusal", refused, err)
		}
	}
	status = http.StatusNotFound
	if _, _, err := fetch.Get(tcbInfoName); err == nil || !strings.Contains(err.Error(), "fetch Intel object") {
		t.Fatalf("a 404 response: %v", err)
	}
}

func TestCandidateRoundTrip(t *testing.T) {
	chain, _ := issuerChainValue(t)
	names := []string{
		"https://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
		tcbInfoName,
		"https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity",
		"https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der",
	}
	var prepared intelResponses
	for i, name := range names {
		response := intelResponse{
			Name: name,
			Body: []byte("body of " + name),
		}
		if i > 0 {
			response.Header = http.Header{"Tcb-Info-Issuer-Chain": {chain}}
		}
		if err := prepared.record(response); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "candidate")
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := prepared.write(out, prepared.manifest("inventory", 7, expires)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m sitecollateral.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Generation != 7 || m.Target != "inventory" || !m.ExpiresAt.Equal(expires) || len(m.Objects) != intelObjectCount {
		t.Fatalf("unexpected manifest %+v", m)
	}
	objects := filepath.Join(out, "objects")
	loaded, err := loadResponses(objects, &m)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if _, body, err := loaded.Get(name); err != nil || string(body) != "body of "+name {
			t.Errorf("%s: %q, %v", name, body, err)
		}
	}

	for want, change := range map[string]func(*sitecollateral.Object){
		"invalid digest":    func(o *sitecollateral.Object) { o.SHA256 = strings.Repeat("Z", 64) },
		"unexpected header": func(o *sitecollateral.Object) { o.Header = http.Header{"Etag": {"1"}} },
		"issuer":            func(o *sitecollateral.Object) { o.Header = http.Header{"Tcb-Info-Issuer-Chain": {"not%20pem"}} },
	} {
		changed := sitecollateral.Manifest{Objects: maps.Clone(m.Objects)}
		object := changed.Objects[tcbInfoName]
		change(&object)
		changed.Objects[tcbInfoName] = object
		if _, err := loadResponses(objects, &changed); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}
