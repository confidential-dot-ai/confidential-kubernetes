// Package sitetest serves signed site collateral to tests.
package sitetest

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sitecollateral"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

// Site is the selection a test site serves: one manifest of Responses, valid for an hour from Time.
type Site struct {
	Target    string
	Time      time.Time
	Responses []sitecollateral.Response
}

type Served struct {
	Profile string
	Server  *httptest.Server

	manifest sitecollateral.Manifest
	mu       sync.Mutex
	bodies   map[string][]byte
}

// Serve signs site as generation 1 and serves it over TLS until the test ends.
func Serve(t testing.TB, site Site) *Served {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Served{
		manifest: manifestOf(site),
		bodies:   make(map[string][]byte),
	}
	for _, response := range site.Responses {
		s.bodies[objectPath(sitecollateral.Digest(response.Body))] = response.Body
	}
	raw, err := json.Marshal(s.manifest)
	if err != nil {
		t.Fatal(err)
	}
	selection := sitecollateral.Selection{
		Generation: s.manifest.Generation,
		SHA256:     sitecollateral.Digest(raw),
	}
	s.bodies["/snapshots/"+selection.SHA256+".json"] = raw
	s.bodies["/snapshots/"+selection.SHA256+".sig"] = ed25519.Sign(key, raw)
	s.Server = httptest.NewTLSServer(s.handler(selection, site.Time))
	t.Cleanup(s.Server.Close)
	s.Profile = writeProfile(t, sitecollateral.Profile{
		Origin:         s.Server.URL,
		TLSCertificate: string(certutil.EncodeCertPEM(s.Server.Certificate().Raw)),
		MediaPublicKey: MediaKeyPEM(t, pub),
		Target:         site.Target,
	})
	return s
}

// ServeBody serves body in place of the response named name.
func (s *Served) ServeBody(t testing.TB, name string, body []byte) {
	t.Helper()
	object, ok := s.manifest.Objects[name]
	if !ok {
		t.Fatalf("the site serves no response named %s", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodies[objectPath(object.SHA256)] = body
}

// MediaKeyPEM encodes pub as a profile's media public key.
func MediaKeyPEM(t testing.TB, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}))
}

func manifestOf(site Site) sitecollateral.Manifest {
	m := sitecollateral.Manifest{
		Generation: 1,
		Target:     site.Target,
		ExpiresAt:  site.Time.Add(time.Hour),
		Objects:    make(map[string]sitecollateral.Object),
	}
	for _, response := range site.Responses {
		m.Objects[response.Name] = sitecollateral.Object{
			SHA256: sitecollateral.Digest(response.Body),
			Header: response.Header,
		}
	}
	return m
}

func objectPath(digest string) string {
	return "/objects/" + digest
}

func (s *Served) handler(selection sitecollateral.Selection, at time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/active" {
			w.Header().Set("X-C8s-Challenge", r.Header.Get("X-C8s-Challenge"))
			w.Header().Set("X-C8s-Time", at.Format(time.RFC3339Nano))
			_ = json.NewEncoder(w).Encode(selection)
			return
		}
		body, ok := s.body(r.URL.Path)
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}
}

func (s *Served) body(path string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, ok := s.bodies[path]
	return body, ok
}

func writeProfile(t testing.TB, p sitecollateral.Profile) string {
	t.Helper()
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
