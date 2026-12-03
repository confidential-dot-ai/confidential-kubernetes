package collateral

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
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

	"github.com/google/go-tdx-guest/pcs"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sitecollateral"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

var tcbInfoName = pcs.TcbInfoURL("00a06d080000")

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
	return url.QueryEscape(string(certutil.EncodeCertPEM(der))), notAfter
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
					pcs.TcbInfoIssuerChainPhrase: {chain},
					"Request-Id":                 {"unrelated"},
				},
				Body: io.NopCloser(strings.NewReader("body of " + r.URL.Path)),
			}, nil
		}),
	}
	var responses intelResponses
	fetch := &capture{
		ctx:    t.Context(),
		client: client,
		record: responses.recordFetched,
	}
	for range 2 {
		header, body, err := fetch.Get(tcbInfoName)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != "body of /tdx/certification/v4/tcb" {
			t.Fatalf("got body %q", body)
		}
		if len(header) != 1 {
			t.Fatalf("got headers %v, want only the issuer chain", header)
		}
		if header[pcs.TcbInfoIssuerChainPhrase][0] != chain {
			t.Fatalf("got issuer chain %q, want %q", header[pcs.TcbInfoIssuerChainPhrase][0], chain)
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
		pcs.QeIdentityURL(),
		pcs.PckCrlURL("platform"),
	}
	var prepared intelResponses
	for i, name := range names {
		response := sitecollateral.Response{
			Name: name,
			Body: []byte("body of " + name),
		}
		if i > 0 {
			response.Header = http.Header{pcs.TcbInfoIssuerChainPhrase: {chain}}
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
	if m.Generation != 7 {
		t.Fatalf("manifest generation %d, want 7", m.Generation)
	}
	if m.Target != "inventory" {
		t.Fatalf("manifest target %q, want inventory", m.Target)
	}
	if !m.ExpiresAt.Equal(expires) {
		t.Fatalf("manifest expiry %s, want %s", m.ExpiresAt, expires)
	}
	if len(m.Objects) != sitecollateral.IntelObjectCount {
		t.Fatalf("manifest names %d objects, want %d", len(m.Objects), sitecollateral.IntelObjectCount)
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
		"issuer":            func(o *sitecollateral.Object) { o.Header = http.Header{pcs.TcbInfoIssuerChainPhrase: {"not%20pem"}} },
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
