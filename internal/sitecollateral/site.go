// Package sitecollateral reads the collateral currently selected by a trusted site.
package sitecollateral

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

var ErrUnavailable = errors.New("site collateral unavailable")

var errNoFreshSelection = fmt.Errorf("%w: missing fresh site selection or authenticated time", ErrUnavailable)

type Profile struct {
	Origin         string `json:"origin"`
	TLSCertificate string `json:"tlsCertificate"`
	MediaPublicKey string `json:"mediaPublicKey"`
	Target         string `json:"target"`
}

type Selection struct {
	Generation uint64 `json:"generation"`
	SHA256     string `json:"sha256"`
}

type Object struct {
	SHA256 string      `json:"sha256"`
	Header http.Header `json:"header,omitempty"`
}

type Manifest struct {
	Generation uint64            `json:"generation"`
	Target     string            `json:"target"`
	ExpiresAt  time.Time         `json:"expiresAt"`
	Objects    map[string]Object `json:"objects"`
}

// Snapshot holds the selection and time authenticated for one evidence verification.
type Snapshot struct {
	Time      time.Time
	Manifest  Manifest
	responses map[string][]byte
}

type authority struct {
	origin string
	cert   *x509.Certificate
	media  ed25519.PublicKey
	client *http.Client
}

func Open(ctx context.Context, path string) (*Snapshot, error) {
	p, err := readProfile(path)
	if err != nil {
		return nil, err
	}
	a, err := p.authority()
	if err != nil {
		return nil, err
	}
	selection, start, err := a.selection(ctx)
	if err != nil {
		return nil, err
	}
	manifest, err := a.manifest(ctx, selection, p.Target, start)
	if err != nil {
		return nil, err
	}
	responses, err := a.intelResponses(ctx, manifest)
	if err != nil {
		return nil, err
	}
	current, at, err := a.selection(ctx)
	if err != nil {
		return nil, err
	}
	unchanged := current == selection && !at.Before(start) && at.Before(manifest.ExpiresAt)
	if !unchanged {
		return nil, errors.New("site selection or validity changed while reading collateral")
	}
	return &Snapshot{
		Time:      at,
		Manifest:  *manifest,
		responses: responses,
	}, nil
}

func readProfile(path string) (Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Profile{}, fmt.Errorf("read trusted site profile: %w", err)
	}
	var p Profile
	if err := strictjson.Unmarshal(data, &p); err != nil {
		return Profile{}, fmt.Errorf("decode site profile: %w", err)
	}
	return p, nil
}

// manifest reads the selected snapshot and authenticates it at site time.
func (a *authority) manifest(ctx context.Context, selection Selection, target string, at time.Time) (*Manifest, error) {
	base := "/snapshots/" + selection.SHA256
	raw, _, err := a.get(ctx, base+".json", "", 4<<20)
	if err != nil {
		return nil, err
	}
	if !matchesDigest(raw, selection.SHA256) {
		return nil, errors.New("active snapshot digest mismatch")
	}
	sig, _, err := a.get(ctx, base+".sig", "", ed25519.SignatureSize)
	if err != nil {
		return nil, err
	}
	manifest, err := Authenticate(raw, sig, a.media, target, at)
	if err != nil {
		return nil, err
	}
	if manifest.Generation != selection.Generation {
		return nil, errors.New("active generation differs from signed snapshot")
	}
	return manifest, nil
}

// intelResponses reads the Intel objects of manifest, keyed by their Intel URL.
func (a *authority) intelResponses(ctx context.Context, manifest *Manifest) (map[string][]byte, error) {
	responses := make(map[string][]byte)
	for name, obj := range manifest.Objects {
		if !strings.HasPrefix(name, "https://") {
			continue
		}
		if len(responses) == 4 {
			return nil, errors.New("target snapshot contains more than four Intel responses")
		}
		body, _, err := a.get(ctx, "/objects/"+obj.SHA256, "", 8<<20)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		if !matchesDigest(body, obj.SHA256) {
			return nil, fmt.Errorf("digest mismatch for %s", name)
		}
		responses[name] = body
	}
	return responses, nil
}

func (a *authority) selection(ctx context.Context) (Selection, time.Time, error) {
	var nonce [32]byte
	rand.Read(nonce[:])
	challenge := hex.EncodeToString(nonce[:])
	active, headers, err := a.get(ctx, "/active", challenge, 1024)
	if err != nil {
		return Selection{}, time.Time{}, err
	}
	at, err := freshSiteTime(headers, challenge)
	if err != nil {
		return Selection{}, time.Time{}, err
	}
	if !a.leafValidAt(at) {
		return Selection{}, time.Time{}, errors.New("site TLS certificate outside its validity at site time")
	}
	selection, err := parseSelection(active)
	if err != nil {
		return Selection{}, time.Time{}, err
	}
	return selection, at, nil
}

// freshSiteTime returns the site time of a response that echoes challenge.
// A site sends each of the two headers exactly once.
func freshSiteTime(headers http.Header, challenge string) (time.Time, error) {
	echoed := headers.Values("X-C8s-Challenge")
	stamps := headers.Values("X-C8s-Time")
	if len(echoed) != 1 || echoed[0] != challenge || len(stamps) != 1 {
		return time.Time{}, errNoFreshSelection
	}
	at, err := time.Parse(time.RFC3339Nano, stamps[0])
	if err != nil {
		return time.Time{}, errNoFreshSelection
	}
	return at, nil
}

func (a *authority) leafValidAt(at time.Time) bool {
	return !at.Before(a.cert.NotBefore) && at.Before(a.cert.NotAfter)
}

func parseSelection(active []byte) (Selection, error) {
	var selection Selection
	if err := strictjson.Unmarshal(active, &selection); err != nil {
		return Selection{}, errors.New("invalid active site selection")
	}
	if selection.Generation == 0 || !isDigest(selection.SHA256) {
		return Selection{}, errors.New("invalid active site selection")
	}
	return selection, nil
}

func (p Profile) authority() (*authority, error) {
	origin, ok := bareHTTPSOrigin(p.Origin)
	if !ok || p.Target == "" {
		return nil, errors.New("site profile requires an HTTPS origin without a path and a target inventory ID")
	}
	leaf, err := tlsLeaf(p.TLSCertificate)
	if err != nil {
		return nil, err
	}
	media, err := MediaKey([]byte(p.MediaPublicKey))
	if err != nil {
		return nil, err
	}
	return &authority{
		origin: origin.String(),
		cert:   leaf,
		media:  media,
		client: pinnedClient(leaf),
	}, nil
}

// bareHTTPSOrigin parses an origin of the form https://host[:port].
func bareHTTPSOrigin(raw string) (*url.URL, bool) {
	origin, err := url.Parse(raw)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" {
		return nil, false
	}
	if origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || origin.ForceQuery {
		return nil, false
	}
	return origin, true
}

// tlsLeaf parses a profile field that holds exactly one certificate and nothing else.
func tlsLeaf(pemText string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("site profile requires one PEM TLS leaf certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse site TLS certificate: %w", err)
	}
	return leaf, nil
}

// pinnedClient opens a new connection for each request and accepts only leaf.
func pinnedClient(leaf *x509.Certificate) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		// The provisioned leaf authenticates site time before its validity can be checked.
		Time: func() time.Time { return leaf.NotBefore },
		VerifyConnection: func(conn tls.ConnectionState) error {
			if !leaf.Equal(conn.PeerCertificates[0]) {
				return errors.New("site TLS leaf differs from the provisioned certificate")
			}
			return nil
		},
	}
	dialer := &net.Dialer{
		Timeout: 3 * time.Second,
	}
	transport := &http.Transport{
		DialContext:            dialer.DialContext,
		TLSClientConfig:        config,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: refuseRedirect,
		Transport:     transport,
	}
}

func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func MediaKey(data []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("expected one PEM media public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse media public key: %w", err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("media public key must be Ed25519")
	}
	return pub, nil
}

func Authenticate(raw, sig []byte, pub ed25519.PublicKey, target string, now time.Time) (*Manifest, error) {
	if !ed25519.Verify(pub, raw, sig) {
		return nil, errors.New("invalid media signature on snapshot")
	}
	var m Manifest
	if err := strictjson.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode signed snapshot: %w", err)
	}
	if !m.numberedSnapshotOf(target) {
		return nil, errors.New("snapshot requires a positive generation, matching inventory ID and named objects")
	}
	if now.IsZero() || !now.Before(m.ExpiresAt) {
		return nil, fmt.Errorf("snapshot expired at %s", m.ExpiresAt.UTC())
	}
	for name, obj := range m.Objects {
		if name == "" || !isDigest(obj.SHA256) {
			return nil, fmt.Errorf("invalid object name or digest for %q", name)
		}
	}
	return &m, nil
}

func (m *Manifest) numberedSnapshotOf(target string) bool {
	return m.Generation != 0 && target != "" && m.Target == target && len(m.Objects) != 0
}

func (a *authority) get(ctx context.Context, path, challenge string, limit int64) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.origin+path, nil)
	if err != nil {
		return nil, nil, err
	}
	if challenge != "" {
		req.Header.Set("X-C8s-Challenge", challenge)
		req.Header.Set("Cache-Control", "no-store")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: GET %s: %w", ErrUnavailable, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("%w: GET %s: %s", ErrUnavailable, path, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: read %s: %w", ErrUnavailable, path, err)
	}
	if int64(len(body)) > limit {
		return nil, nil, fmt.Errorf("site response %s exceeds %d bytes", path, limit)
	}
	return body, resp.Header, nil
}

func (s *Snapshot) Get(name string) (map[string][]string, []byte, error) {
	body, ok := s.responses[name]
	if !ok {
		return nil, nil, fmt.Errorf("snapshot %d lacks %s", s.Manifest.Generation, name)
	}
	return s.Manifest.Objects[name].Header.Clone(), body, nil
}

// isDigest reports whether s is a SHA-256 as 64 lowercase hex characters.
func isDigest(s string) bool {
	return types.IsCanonicalDigest("sha256:" + s)
}

func matchesDigest(data []byte, digest string) bool {
	return fmt.Sprintf("%x", sha256.Sum256(data)) == digest
}
