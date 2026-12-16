package sitecollateral

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

const (
	signedObjectName = "https://vendor.example/signed"
	issuerChain      = "vendor chain"
)

// siteCase leaves a site field zero to serve the healthy read of generation B at now.
type siteCase struct {
	name            string
	selected        Selection
	raw             []byte
	sig             []byte
	body            []byte
	siteTime        time.Time
	omitSiteTime    bool
	omitEcho        bool
	siteDown        bool
	atConfirmation  func(selection *Selection, at *time.Time)
	wantPass        bool
	wantUnavailable bool
}

func TestSiteSelection(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	obj := []byte("vendor response")
	sign := func(gen uint64) ([]byte, []byte, Selection) {
		m := Manifest{
			Generation: gen,
			Target:     "platform1",
			ExpiresAt:  now.Add(time.Hour),
			Objects: map[string]Object{
				signedObjectName: {
					SHA256: Digest(obj),
					Header: http.Header{"Issuer-Chain": {issuerChain}},
				},
			},
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		selection := Selection{
			Generation: gen,
			SHA256:     Digest(raw),
		}
		return raw, ed25519.Sign(key, raw), selection
	}
	rawA, sigA, activeA := sign(1)
	rawB, sigB, activeB := sign(2)
	healthy := siteCase{
		selected: activeB,
		raw:      rawB,
		sig:      sigB,
		body:     obj,
		siteTime: now,
	}
	for _, tc := range []siteCase{
		{
			name:     "first generation",
			selected: activeA,
			raw:      rawA,
			sig:      sigA,
			wantPass: true,
		},
		{
			name:     "new generation",
			wantPass: true,
		},
		{
			name: "restored older store",
			raw:  rawA,
			sig:  sigA,
		},
		{
			name: "changed object",
			body: []byte("another"),
		},
		{
			name: "changed signature",
			sig:  sigA,
		},
		{
			name: "wrong generation",
			selected: Selection{
				Generation: 1,
				SHA256:     activeB.SHA256,
			},
		},
		{
			name:     "expired",
			siteTime: now.Add(time.Hour),
		},
		{
			name:            "missing site time",
			omitSiteTime:    true,
			wantUnavailable: true,
		},
		{
			name:            "replayed selection",
			omitEcho:        true,
			wantUnavailable: true,
		},
		{
			name: "changed during read",
			atConfirmation: func(selection *Selection, _ *time.Time) {
				*selection = activeA
			},
		},
		{
			name: "expired during read",
			atConfirmation: func(_ *Selection, at *time.Time) {
				*at = now.Add(time.Hour)
			},
		},
		{
			name: "clock moved back",
			atConfirmation: func(_ *Selection, at *time.Time) {
				*at = now.Add(-time.Second)
			},
		},
		{
			name:     "site time before the leaf is valid",
			siteTime: time.Date(1969, 12, 31, 0, 0, 0, 0, time.UTC),
		},
		{
			name:            "site unavailable",
			siteDown:        true,
			wantUnavailable: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc := tc.withDefaults(healthy)
			server := httptest.NewTLSServer(siteHandler(t, tc, Digest(obj)))
			defer server.Close()
			p := Profile{
				Origin:         server.URL,
				Target:         "platform1",
				TLSCertificate: string(certutil.EncodeCertPEM(server.Certificate().Raw)),
				MediaPublicKey: string(pem.EncodeToMemory(&pem.Block{
					Type:  "PUBLIC KEY",
					Bytes: pubDER,
				})),
			}
			snap, err := Open(context.Background(), writeProfile(t, p))
			if err == nil {
				assertFreshConnectionClient(t, p)
				err = checkSelectedObject(t, snap, obj, tc.siteTime)
			}
			if (err == nil) != tc.wantPass || errors.Is(err, ErrUnavailable) != tc.wantUnavailable {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
	if _, err := Authenticate(rawB, sigB, pub, "platform1", now.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "snapshot expired") {
		t.Fatalf("at the expiry instant: %v, want snapshot expired", err)
	}
}

func (tc siteCase) withDefaults(healthy siteCase) siteCase {
	if tc.selected == (Selection{}) {
		tc.selected = healthy.selected
	}
	if tc.raw == nil {
		tc.raw = healthy.raw
	}
	if tc.sig == nil {
		tc.sig = healthy.sig
	}
	if tc.body == nil {
		tc.body = healthy.body
	}
	if tc.siteTime.IsZero() {
		tc.siteTime = healthy.siteTime
	}
	return tc
}

// siteHandler serves tc's selection, its signed snapshot and the object named objectDigest.
func siteHandler(t *testing.T, tc siteCase, objectDigest string) http.HandlerFunc {
	reads := 0
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/active":
			if tc.siteDown {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			reads++
			active := tc
			confirmsSelection := reads == 2
			if confirmsSelection && tc.atConfirmation != nil {
				tc.atConfirmation(&active.selected, &active.siteTime)
			}
			active.writeActive(t, w, r)
		case "/snapshots/" + tc.selected.SHA256 + ".json":
			_, _ = w.Write(tc.raw)
		case "/snapshots/" + tc.selected.SHA256 + ".sig":
			_, _ = w.Write(tc.sig)
		case "/objects/" + objectDigest:
			_, _ = w.Write(tc.body)
		default:
			http.NotFound(w, r)
		}
	}
}

func (tc siteCase) writeActive(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if tc.omitSiteTime {
		w.Header()["X-C8s-Time"] = nil
	} else {
		w.Header().Set("X-C8s-Time", tc.siteTime.Format(time.RFC3339Nano))
	}
	challenge, err := hex.DecodeString(r.Header.Get("X-C8s-Challenge"))
	if err != nil || len(challenge) != 32 {
		t.Error("missing 256-bit challenge")
	}
	if !tc.omitEcho {
		w.Header().Set("X-C8s-Challenge", r.Header.Get("X-C8s-Challenge"))
	}
	_ = json.NewEncoder(w).Encode(tc.selected)
}

func writeProfile(t *testing.T, p Profile) string {
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertFreshConnectionClient(t *testing.T, p Profile) {
	site, err := p.authority()
	if err != nil {
		t.Fatal(err)
	}
	transport := site.client.Transport.(*http.Transport)
	if !transport.DisableKeepAlives || transport.TLSClientConfig.ClientSessionCache != nil {
		t.Fatal("site client must open a new, unresumed connection for each request")
	}
	if site.client.Timeout <= 0 || site.client.Timeout > 10*time.Second {
		t.Fatalf("site HTTP timeout = %s, want a positive bound of at most ten seconds", site.client.Timeout)
	}
}

// checkSelectedObject returns the error of reading the signed object from snap.
func checkSelectedObject(t *testing.T, snap *Snapshot, obj []byte, siteTime time.Time) error {
	if _, _, err := snap.Get("https://unselected.example"); err == nil {
		t.Error("accepted an unlisted object")
	}
	headers, data, err := snap.Get(signedObjectName)
	if err != nil {
		return err
	}
	if !snap.Time.Equal(siteTime) {
		t.Fatalf("authenticated time = %s, want %s", snap.Time, siteTime)
	}
	if string(data) != string(obj) {
		t.Fatalf("object body = %q, want %q", data, obj)
	}
	if got := http.Header(headers).Get("Issuer-Chain"); got != issuerChain {
		t.Fatalf("issuer chain = %q, want %q", got, issuerChain)
	}
	return nil
}

func TestStrictPEMProfileParsingRejectsSmuggledBlocks(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	if _, err := MediaKey([]byte(pubPEM)); err != nil {
		t.Fatalf("MediaKey(valid): %v", err)
	}
	pubHeaders := string(pem.EncodeToMemory(&pem.Block{
		Type:    "PUBLIC KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   pubDER,
	}))
	for name, tc := range map[string]struct {
		data string
		want string
	}{
		"leading text":   {"comment\n" + pubPEM, "nothing before it"},
		"PEM headers":    {pubHeaders, "must carry no PEM headers"},
		"skipped block":  {"-----BEGIN PUBLIC KEY-----\n!!\n" + pubPEM, "malformed PEM block"},
		"trailing block": {pubPEM + pubPEM, "nothing after it"},
		"wrong type":     {string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pubDER})), "must be a PEM PUBLIC KEY block"},
	} {
		if _, err := MediaKey([]byte(tc.data)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("MediaKey(%s) = %v, want error containing %q", name, err, tc.want)
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "site.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(certutil.EncodeCertPEM(certDER))
	if _, err := tlsLeaf(certPEM); err != nil {
		t.Fatalf("tlsLeaf(valid): %v", err)
	}
	certHeaders := string(pem.EncodeToMemory(&pem.Block{
		Type:    "CERTIFICATE",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   certDER,
	}))
	for name, tc := range map[string]struct {
		data string
		want string
	}{
		"leading text":   {"subject=site\n" + certPEM, "nothing before it"},
		"PEM headers":    {certHeaders, "must carry no PEM headers"},
		"skipped block":  {"-----BEGIN CERTIFICATE-----\n!!\n" + certPEM, "malformed PEM block"},
		"trailing block": {certPEM + certPEM, "nothing after it"},
		"wrong type":     {pubPEM, "must be a PEM CERTIFICATE block"},
	} {
		if _, err := tlsLeaf(tc.data); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("tlsLeaf(%s) = %v, want error containing %q", name, err, tc.want)
		}
	}
}
