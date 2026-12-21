package taattest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/credvolume"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/taidentity"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// routedServer is a ta-attest server whose tunnel routes by a manifest,
// with a workload backend "web" holding a named leaf from the mesh CA. Its
// /big answers with bigResponseBytes, and its /forever streams until the
// request is cancelled, then reports on foreverEnded.
type routedServer struct {
	ts         *httptest.Server
	srv        *Server
	proxy      *routing.Proxy
	transports *routing.Transports
	bindings   *Bindings
	env        routes.Envelope // the last envelope apply accepted
	ca         *issuer.CA
	meshDir    string // the router's credential volume
	state      *routing.State
	clock      *testClock
	signer     *operatorauth.Signer
	keys       []*ecdsa.PublicKey
	backend    string
	lastHost   chan string
	// lastPeer is the router leaf the backend last saw on its mesh connection.
	lastPeer atomic.Pointer[x509.Certificate]
	// foreverEnded receives once per /forever request the backend stopped.
	foreverEnded chan struct{}
}

const bigResponseBytes = 24 << 20

func newRoutedServer(t *testing.T, opts ...func(*routing.ProxyConfig, *Config)) *routedServer {
	t.Helper()
	// The engine's own mesh CA: the test identity's CA key is not kept.
	ca, err := issuer.NewCA("mesh", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	routerLeaf := namedLeaf(t, ca, "router")
	rs := &routedServer{clock: &testClock{now: time.Now()}, lastHost: make(chan string, 16), foreverEnded: make(chan struct{}, 1)}

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write(make([]byte, bigResponseBytes))
			return
		case "/forever":
			defer func() { rs.foreverEnded <- struct{}{} }()
			rc := http.NewResponseController(w)
			for r.Context().Err() == nil {
				if _, err := io.WriteString(w, "data: tick\n\n"); err != nil {
					return
				}
				_ = rc.Flush()
				time.Sleep(10 * time.Millisecond)
			}
			return
		}
		rs.lastPeer.Store(testutil.MeshPeer(r))
		rs.lastHost <- r.Host
		_, _ = io.WriteString(w, "web saw "+r.RequestURI)
	}))
	// A member backend serves the mesh profile: its endpoint holds its leaf,
	// answers the mesh protocol and carries plain HTTP inside it.
	testutil.ServeMeshBackend(backend, namedLeaf(t, ca, "web"))
	backend.StartTLS()
	t.Cleanup(backend.Close)
	rs.backend = strings.TrimPrefix(backend.URL, "https://")

	opKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := certutil.MarshalECKeyPEM(opKey)
	if err != nil {
		t.Fatal(err)
	}
	if rs.signer, err = operatorauth.NewSignerFromKeyPEM(keyPEM); err != nil {
		t.Fatal(err)
	}
	rs.keys = []*ecdsa.PublicKey{&opKey.PublicKey}

	routerIdentity, meshDir := publishedMeshIdentity(t, routerLeaf, ca)
	rs.ca, rs.meshDir = ca, meshDir
	rs.state = routing.NewState(routing.StateConfig{Reserved: defaultReservedPaths, MeshCAs: routerIdentity.MeshCAs, Now: rs.clock.Now})
	rs.transports = routing.NewTransports(routing.TransportConfig{MeshIdentity: routerIdentity.Credential})
	rs.bindings = NewBindings()
	proxyCfg := routing.ProxyConfig{
		State:      rs.state,
		Transports: rs.transports,
		Bindings:   rs.bindings,
	}
	srvCfg := Config{
		Logger:          slog.New(slog.DiscardHandler),
		Evidence:        fixedEvidence{},
		FrontDoorMode:   types.FrontDoorModeTA,
		ServingCertFile: volumeFile(meshDir, "tls.crt"),
		// The attestation endpoints bind the leaf the router dials with, as
		// the chart mounts one credential for both.
		MeshIdentityCertFile: volumeFile(meshDir, "tls.crt"),
		MeshIdentityKeyFile:  volumeFile(meshDir, "tls.key"),
		MeshIdentityCAFile:   volumeFile(meshDir, "ca.crt"),
		Bindings:             rs.bindings,
	}
	for _, opt := range opts {
		opt(&proxyCfg, &srvCfg)
	}
	rs.proxy = routing.NewProxy(proxyCfg)
	srvCfg.Routes = rs.proxy
	rs.srv = NewServer(srvCfg)
	rs.ts = httptest.NewServer(rs.srv.Handler())
	t.Cleanup(rs.ts.Close)
	return rs
}

// testSandboxID is the workload instance a member leaf names.
const testSandboxID = "8d9f6c2b1a0e8d9f6c2b1a0e8d9f6c2b1a0e8d9f6c2b1a0e8d9f6c2b1a0e8d9f"

func namedLeaf(t *testing.T, ca *issuer.CA, workload string) tls.Certificate {
	t.Helper()
	return namedLeafUnder(t, ca, workload, bytes.Repeat([]byte{0x42}, 32))
}

// namedLeafUnder is namedLeaf stamped under allowlist digest; an empty
// workload stamps nothing.
func namedLeafUnder(t *testing.T, ca *issuer.CA, workload string, digest []byte) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	params := issuer.SignCSRParams{CSR: csr, TTL: 30 * time.Minute, SandboxID: testSandboxID}
	if workload != "" {
		params.MatchedWorkload = &armtls.MatchedWorkload{Name: workload, AllowlistVersion: "1", AllowlistDigest: digest}
	}
	certPEM, _, _, err := ca.SignCSR(params)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := certutil.MarshalECKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

// publishedMeshIdentity publishes leaf and its CA as one credential generation
// on a credential volume, the way get-cert does, and returns the router's
// identity read from it and the volume directory.
func publishedMeshIdentity(t *testing.T, leaf tls.Certificate, ca *issuer.CA) (*routing.MeshIdentity, string) {
	t.Helper()
	dir := t.TempDir()
	publishLeaf(t, dir, leaf, ca)
	identity, err := routing.NewMeshIdentity(volumeFile(dir, "tls.crt"), volumeFile(dir, "tls.key"), volumeFile(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	return identity, dir
}

func volumeFile(dir, name string) string { return filepath.Join(dir, name) }

// publishLeaf writes leaf and ca as the next generation of the credential
// volume in dir and flips the pointer onto it, replacing the stable reader
// paths beside it.
func publishLeaf(t *testing.T, dir string, leaf tls.Certificate, ca *issuer.CA) {
	t.Helper()
	key, ok := leaf.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("leaf key is %T, want an ECDSA key", leaf.PrivateKey)
	}
	keyPEM, err := certutil.MarshalECKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "generations"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	generation := filepath.Join("generations", strconv.Itoa(len(entries)+1))
	if err := os.MkdirAll(filepath.Join(dir, generation), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"tls.crt": certutil.EncodeCertPEM(leaf.Certificate[0]),
		"tls.key": keyPEM,
		"ca.crt":  certutil.EncodeCertPEM(ca.Cert.Raw),
	} {
		for _, path := range []string{filepath.Join(dir, generation, name), filepath.Join(dir, name)} {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	pointer := filepath.Join(dir, "current")
	if err := os.Symlink(generation, pointer+".next"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pointer+".next", pointer); err != nil {
		t.Fatal(err)
	}
}

// apply signs a manifest routing app.example to the web backend.
func (rs *routedServer) apply(t *testing.T, revision uint64, maxAge time.Duration) {
	t.Helper()
	manifest := rs.manifest(t, revision, maxAge)
	auth, err := rs.signer.Authorization(http.MethodPut, routes.Path, manifest)
	if err != nil {
		t.Fatal(err)
	}
	env := routes.Envelope{Manifest: manifest, Token: strings.TrimPrefix(auth, "Bearer ")}
	if _, err := rs.state.Accept(env, rs.keys); err != nil {
		t.Fatalf("Accept(revision %d) = %v, want nil", revision, err)
	}
	rs.env = env
}

// manifest is the manifest apply signs.
func (rs *routedServer) manifest(t *testing.T, revision uint64, maxAge time.Duration) []byte {
	t.Helper()
	manifest, err := json.Marshal(map[string]any{
		"schema":        routes.Schema,
		"revision":      revision,
		"notBefore":     "2020-01-01T00:00:00Z",
		"maxAgeSeconds": int(maxAge / time.Second),
		"hosts": map[string]any{"app.example": map[string]any{"routes": []any{
			map[string]any{"path": "/", "match": "prefix", "backend": map[string]string{"address": rs.backend, "workload": "web"}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return manifest
}

// handshakeCodes returns the error code each attested handshake answers with,
// or "" for success.
func (rs *routedServer) handshakeCodes(t *testing.T) (pq, lb string) {
	t.Helper()
	ck, err := overenc.GenerateClientKey()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(types.AttestPQRequest{Nonce: b64url(make([]byte, 32)), XWingEK: b64url(ck.EncapsulationKey())})
	pqResp := postAttestPQ(t, rs.ts.URL, body)
	lbResp, err := http.Get(rs.ts.URL + "/.well-known/c8s/attest-lb?nonce=" + b64url(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return errorCode(t, pqResp), errorCode(t, lbResp)
}

func errorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return ""
	}
	var e types.ErrorResponse
	if err := json.NewDecoder(resp.Body).Decode(&e); err != nil {
		t.Fatalf("status %d with undecodable body: %v", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d (%s), want 200 or 503", resp.StatusCode, e.Error)
	}
	return e.Error
}

func TestA2F2HandshakeGates(t *testing.T) {
	t.Parallel()
	rs := newRoutedServer(t)
	if pq, lb := rs.handshakeCodes(t); pq != types.ErrorCodeRoutesUnavailable || lb != types.ErrorCodeRoutesUnavailable {
		t.Fatalf("handshakes before the first apply = %q, %q, want %q (A2)", pq, lb, types.ErrorCodeRoutesUnavailable)
	}
	rs.apply(t, 1, time.Minute)
	if pq, lb := rs.handshakeCodes(t); pq != "" || lb != "" {
		t.Fatalf("handshakes after apply = %q, %q, want success", pq, lb)
	}
	rs.clock.Advance(time.Minute)
	if pq, lb := rs.handshakeCodes(t); pq != types.ErrorCodeRoutesStale || lb != types.ErrorCodeRoutesStale {
		t.Fatalf("handshakes when stale = %q, %q, want %q (F2)", pq, lb, types.ErrorCodeRoutesStale)
	}
	rs.apply(t, 1, time.Minute) // F3
	if pq, lb := rs.handshakeCodes(t); pq != "" || lb != "" {
		t.Fatalf("handshakes after a refresh = %q, %q, want success (F3)", pq, lb)
	}
}

func TestA7M1TunnelRoutesByManifest(t *testing.T) {
	rs := newRoutedServer(t)
	rs.apply(t, 1, time.Hour)
	channel, sessionID := establishSession(t, rs.ts.URL, make([]byte, 32))

	resp := tunnel(t, rs.ts.URL, channel, sessionID, types.TunnelRequest{
		Method:  "GET",
		Path:    "/v1/../models?x=1",
		Headers: []types.HeaderField{{Name: "Host", Value: "app.example"}},
	})
	if resp.Status != http.StatusOK || string(resp.Body) != "web saw /models?x=1" {
		t.Fatalf("tunnel GET = %d %q, want 200 %q (A7, B6)", resp.Status, resp.Body, "web saw /models?x=1")
	}
	if got := <-rs.lastHost; got != "app.example" {
		t.Fatalf("backend Host = %q, want the sealed Host (M1)", got)
	}

	resp = tunnel(t, rs.ts.URL, channel, sessionID, types.TunnelRequest{Method: "GET", Path: "/"})
	if resp.Status != http.StatusBadRequest {
		t.Fatalf("tunnel GET without a sealed Host = %d, want 400 (M1)", resp.Status)
	}
}

// TestTunnelStalledClientFreesBudget: a client that stalls its upload or its
// download holds its tunnel budget only until it has made no progress for the
// I/O timeout, though it stays connected.
func TestTunnelStalledClientFreesBudget(t *testing.T) {
	host := types.HeaderField{Name: "Host", Value: "app.example"}
	tests := []struct {
		name string
		// stall sends a tunnel request on conn and stops reading or writing.
		stall func(t *testing.T, conn net.Conn, sessionID string, recBody []byte)
	}{
		{"upload", func(t *testing.T, conn net.Conn, sessionID string, recBody []byte) {
			fmt.Fprintf(conn, "POST /.well-known/c8s/tunnel HTTP/1.1\r\nHost: router\r\nX-C8s-Session: %s\r\nContent-Type: application/cbor\r\nContent-Length: %d\r\n\r\n%s",
				sessionID, len(recBody)+1, recBody)
			// Let it take the budget before the probes race it there.
			time.Sleep(50 * time.Millisecond)
		}},
		{"download", func(t *testing.T, conn net.Conn, sessionID string, recBody []byte) {
			fmt.Fprintf(conn, "POST /.well-known/c8s/tunnel HTTP/1.1\r\nHost: router\r\nX-C8s-Session: %s\r\nContent-Type: application/cbor\r\nContent-Length: %d\r\n\r\n%s",
				sessionID, len(recBody), recBody)
			// The status line arrives once the handler is writing the sealed
			// body, which outgrows the socket buffers while this client reads
			// no further.
			if status, err := bufio.NewReader(conn).ReadString('\n'); err != nil || !strings.Contains(status, " 200 ") {
				t.Fatalf("stalled tunnel response = %q, %v, want 200", status, err)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rs := newRoutedServer(t, func(p *routing.ProxyConfig, s *Config) {
				p.TunnelBudget = oneSmallRequestBudget
				s.TunnelIOTimeout = 500 * time.Millisecond
			})
			rs.apply(t, 1, time.Hour)
			channel, sessionID := establishSession(t, rs.ts.URL, make([]byte, 32))
			recBody := sealTunnelRequest(t, channel, types.TunnelRequest{Method: "GET", Path: "/big", Headers: []types.HeaderField{host}}).Body
			conn, err := net.Dial("tcp", rs.ts.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			tc.stall(t, conn, sessionID, recBody)
			start := time.Now()

			get := func() (int, string) {
				resp := postSealedTunnel(t, rs.ts.URL, channel, sessionID, types.TunnelRequest{Method: "GET", Path: "/", Headers: []types.HeaderField{host}})
				defer resp.Body.Close()
				var refusal types.ErrorResponse
				_ = json.NewDecoder(resp.Body).Decode(&refusal)
				return resp.StatusCode, refusal.Error
			}
			// The stalled upload takes the budget once its headers are parsed.
			for {
				code, errCode := get()
				if code == http.StatusServiceUnavailable && errCode == types.ErrorCodeTunnelBusy {
					break
				}
				if time.Since(start) > time.Second/2 {
					t.Fatalf("tunnel while a stalled request holds the budget = %d %q, want %d %q", code, errCode, http.StatusServiceUnavailable, types.ErrorCodeTunnelBusy)
				}
				time.Sleep(10 * time.Millisecond)
			}
			for {
				if code, _ := get(); code == http.StatusOK {
					break
				}
				if time.Since(start) > 10*time.Second {
					t.Fatal("tunnel budget never freed while the stalled client stayed connected")
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

// TestTunnelClientDisconnectStopsTheBackend: a client that leaves mid-stream
// stops the backend exchange and frees its tunnel budget well before the I/O
// timeout, though the backend would stream forever.
func TestTunnelClientDisconnectStopsTheBackend(t *testing.T) {
	host := types.HeaderField{Name: "Host", Value: "app.example"}
	rs := newRoutedServer(t, func(p *routing.ProxyConfig, s *Config) {
		p.TunnelBudget = oneSmallRequestBudget
		s.TunnelIOTimeout = time.Minute
	})
	rs.apply(t, 1, time.Hour)
	holder, sessionID := establishSession(t, rs.ts.URL, make([]byte, 32))
	sealed := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/forever", Headers: []types.HeaderField{host}})
	httpResp := postTunnelBody(t, rs.ts.URL, sessionID, sealed.Body)
	_, rest, err := sealed.OpenResponse(httpResp.Body)
	if err != nil {
		t.Fatalf("OpenResponse() = %v", err)
	}
	if _, err := io.ReadFull(rest, make([]byte, 1)); err != nil {
		t.Fatalf("first body byte = %v, want the stream started", err)
	}

	httpResp.Body.Close()

	select {
	case <-rs.foreverEnded:
	case <-time.After(10 * time.Second):
		t.Fatal("backend still streaming after the client left")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp := postSealedTunnel(t, rs.ts.URL, holder, sessionID, types.TunnelRequest{Method: "GET", Path: "/", Headers: []types.HeaderField{host}})
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tunnel after the client left = %d, want 200 once its budget is freed", resp.StatusCode)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// slowReader pauses after every 64 KiB so a 24 MiB response paces steadily
// above the idle timeout regardless of how the OS chunks TCP reads.
type slowReader struct {
	r     io.Reader
	since int
	pause time.Duration
}

func (s *slowReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p[:min(len(p), 64<<10)])
	s.since += n
	if s.since >= 64<<10 {
		s.since -= 64 << 10
		time.Sleep(s.pause)
	}
	return n, err
}

// TestTunnelSlowClientGetsWholeResponse: a client that reads a sealed
// response slower than it could cross within the I/O timeout, but never
// stops, receives it whole.
func TestTunnelSlowClientGetsWholeResponse(t *testing.T) {
	const timeout = 400 * time.Millisecond
	rs := newRoutedServer(t, func(_ *routing.ProxyConfig, s *Config) { s.TunnelIOTimeout = timeout })
	rs.apply(t, 1, time.Hour)
	channel, sessionID := establishSession(t, rs.ts.URL, make([]byte, 32))
	sealed := sealTunnelRequest(t, channel, types.TunnelRequest{Method: "GET", Path: "/big", Headers: []types.HeaderField{{Name: "Host", Value: "app.example"}}})
	start := time.Now()
	httpResp := postTunnelBody(t, rs.ts.URL, sessionID, sealed.Body)
	defer httpResp.Body.Close()
	resp := openTunnelReply(t, sealed, &slowReader{r: httpResp.Body, pause: 3 * time.Millisecond})
	if elapsed := time.Since(start); elapsed < 2*timeout {
		t.Fatalf("slow read took %v, want over %v for the test to mean anything", elapsed, 2*timeout)
	}
	if resp.Status != http.StatusOK || len(resp.Body) != bigResponseBytes {
		t.Fatalf("slowly read tunnel GET /big = %d with %d bytes, want 200 with %d", resp.Status, len(resp.Body), bigResponseBytes)
	}
}

// oneRequestBudget covers one full-size tunnelled request.
var oneRequestBudget = routing.TunnelReservation(tunnelBodyLimit)

// oneSmallRequestBudget admits one tunnelled request of up to 1 KiB at a time.
var oneSmallRequestBudget = routing.TunnelReservation(1 << 10)

// TestTunnelBudgetNeedsSession: a request naming no live session, or
// declaring an oversized record, is refused before it reads the body, so a
// slow sender holds no budget while a session's request gets through.
func TestTunnelBudgetNeedsSession(t *testing.T) {
	rs := newRoutedServer(t, func(p *routing.ProxyConfig, _ *Config) { p.TunnelBudget = oneSmallRequestBudget })
	rs.apply(t, 1, time.Hour)
	channel, sessionID := establishSession(t, rs.ts.URL, make([]byte, 32))
	tests := []struct {
		name, session string
		length        int
		want          string
	}{
		{"no session", "", 1024, " 401 "},
		{"unknown session", "forged", 1024, " 401 "},
		{"oversized record", sessionID, tunnelBodyLimit + 1, " 413 "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.Dial("tcp", rs.ts.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			// Headers and one byte of the body, then nothing.
			fmt.Fprintf(conn, "POST /.well-known/c8s/tunnel HTTP/1.1\r\nHost: router\r\nX-C8s-Session: %s\r\nContent-Type: application/cbor\r\nContent-Length: %d\r\n\r\nx",
				tc.session, tc.length)
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if status, err := bufio.NewReader(conn).ReadString('\n'); err != nil || !strings.Contains(status, tc.want) {
				t.Fatalf("stalled tunnel upload = %q, %v, want%s", status, err, tc.want)
			}
			// The previous subtest's request releases its budget after its
			// response is on the wire; the stalled upload stays open throughout.
			deadline := time.Now().Add(2 * time.Second)
			for {
				resp := postSealedTunnel(t, rs.ts.URL, channel, sessionID, types.TunnelRequest{Method: "GET", Path: "/", Headers: []types.HeaderField{{Name: "Host", Value: "app.example"}}})
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					break
				}
				if resp.StatusCode != http.StatusServiceUnavailable || time.Now().After(deadline) {
					t.Fatalf("tunnel beside a stalled refused upload = %d, want %d", resp.StatusCode, http.StatusOK)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func TestCheckRoutingFlags(t *testing.T) {
	t.Parallel()
	base := config{attestationAPIURL: "http://127.0.0.1:9"}
	routed := func(edit func(*config)) config {
		c := base
		c.routing = routingConfig{taURL: "https://ta:8443", pollInterval: time.Second, backendTimeout: time.Hour, backendMaxConns: routing.DefaultMaxConnsPerHost, host: "127.0.0.1", port: 8802}
		if edit != nil {
			edit(&c)
		}
		return c
	}
	tests := []struct {
		name    string
		cfg     config
		wantSub string
	}{
		{"routed", routed(nil), ""},
		{"no Trust Authority", routed(func(c *config) { c.routing.taURL = "" }), "--ta-url is required"},
		{"tunnel budget under one request", routed(func(c *config) { c.routing.tunnelBudget = quantityFlag{bytes: oneRequestBudget - 1, set: true} }), "--tunnel-budget"},
		{"Trust Authority without attestation api", routed(func(c *config) { c.attestationAPIURL = "" }), "--attestation-api-url"},
		{"non-loopback routing host", routed(func(c *config) { c.routing.host = "0.0.0.0" }), "loopback"},
		{"routing port above 65535", routed(func(c *config) { c.routing.port = 65536 }), "--routing-port must be between"},
		{"negative routing port", routed(func(c *config) { c.routing.port = -1 }), "--routing-port must be between"},
		{"zero poll interval", routed(func(c *config) { c.routing.pollInterval = 0 }), "--routes-poll-interval"},
		{"zero backend timeout", routed(func(c *config) { c.routing.backendTimeout = 0 }), "--backend-timeout"},
		{"negative backend timeout", routed(func(c *config) { c.routing.backendTimeout = -time.Second }), "--backend-timeout"},
		{"zero backend connections", routed(func(c *config) { c.routing.backendMaxConns = 0 }), "--backend-max-conns"},
		{"publish routes", routed(func(c *config) { c.routing.publish = true }), ""},
		{"publish routes without a Trust Authority", routed(func(c *config) { c.routing.publish = true; c.routing.taURL = "" }), "--publish-routes requires --ta-url"},
		{"measured policies", routed(func(c *config) { c.measuredPolicies = "/run/nri/measured-policies" }), ""},
		{"default reserved paths", routed(func(c *config) { c.routing.reservedPaths = defaultReservedPaths }), ""},
		{"reserved path /a//b", routed(func(c *config) { c.routing.reservedPaths = []string{"/ok", "/a//b"} }), "--reserved-paths"},
		{"reserved path /Foo%7e", routed(func(c *config) { c.routing.reservedPaths = []string{"/ok", "/Foo%7e"} }), "--reserved-paths"},
		{"reserved path empty", routed(func(c *config) { c.routing.reservedPaths = []string{"/ok", ""} }), "--reserved-paths"},
		{"reserved path /a/../b", routed(func(c *config) { c.routing.reservedPaths = []string{"/ok", "/a/../b"} }), "--reserved-paths"},
		{"reserved path x", routed(func(c *config) { c.routing.reservedPaths = []string{"/ok", "x"} }), "--reserved-paths"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRoutingFlags(tc.cfg)
			if tc.wantSub == "" {
				if err != nil {
					t.Fatalf("checkRoutingFlags() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("checkRoutingFlags() = %v, want an error containing %q", err, tc.wantSub)
			}
		})
	}
}

func TestW6OperatorKeySource(t *testing.T) {
	ta, err := routing.NewTAClient("https://ta:8443", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	write := func(name string, b []byte) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	present := write("operator-pubkey", keyPEM)
	other := write("keys.pem", keyPEM)
	empty := write("operator-pubkey", []byte("no keys"))
	missing := filepath.Join(t.TempDir(), "operator-pubkey")
	logger := slog.New(slog.DiscardHandler)
	tests := []struct {
		name    string
		cfg     routingConfig
		want    routing.KeySource
		wantErr bool
	}{
		{"W6 launch configuration", routingConfig{launchKeysFile: present}, routing.KeyFile(present), false},
		{"W6 launch configuration over a configured file", routingConfig{launchKeysFile: present, operatorKeysFile: other}, routing.KeyFile(present), false},
		{"W6 configured file", routingConfig{launchKeysFile: missing, operatorKeysFile: other}, routing.KeyFile(other), false},
		{"W6 configured file absent", routingConfig{launchKeysFile: missing, operatorKeysFile: missing}, nil, true},
		{"W6 Trust Authority", routingConfig{launchKeysFile: missing}, ta, false},
		{"W6 launch configuration without keys", routingConfig{launchKeysFile: empty}, nil, true},
		{"W6 configured file without keys", routingConfig{launchKeysFile: missing, operatorKeysFile: empty}, nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := operatorKeySource(tc.cfg, ta, logger)
			if (err != nil) != tc.wantErr {
				t.Fatalf("operatorKeySource() error = %v, want error %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("operatorKeySource() = %v, want %v", got, tc.want)
			}
		})
	}
}

// A router whose launch configuration carries no operator keys takes both the
// manifest and its keys from the Trust Authority it polls, so the client is built only for
// a pinned one.
func TestRoutingRefusesAnUnpinnedTA(t *testing.T) {
	cfg := routedRunConfig(t, freePort(t))
	cfg.routing.imagePolicyFile = ""
	if _, err := newRoutingEngine(cfg, NewBindings(), slog.New(slog.DiscardHandler)); !errors.Is(err, taidentity.ErrPinUnbound) {
		t.Fatalf("newRoutingEngine() = %v, want errors.Is taidentity.ErrPinUnbound", err)
	}
}

func TestRoutingFlagDefaults(t *testing.T) {
	flags := NewCmd().Flags()
	for _, tc := range []struct{ flag, want string }{
		{"routes-poll-interval", "30s"},
		{"routing-port", "0"},
		{"routing-host", "127.0.0.1"},
		{"backend-timeout", "1h0m0s"},
		{"operator-keys-file", ""},
	} {
		f := flags.Lookup(tc.flag)
		if f == nil {
			t.Fatalf("missing --%s flag", tc.flag)
		}
		if f.DefValue != tc.want {
			t.Fatalf("default --%s = %q, want %q", tc.flag, f.DefValue, tc.want)
		}
	}
	if flags.Lookup("image-policy-file") == nil {
		t.Fatal("missing --image-policy-file flag")
	}
}

// TestRunRoutingListenerBeforeFirstApply runs ta-attest against a Trust Authority that
// cannot be reached: the routing listener answers 503 (A2) while readiness
// stays 200.
func TestRunRoutingListenerBeforeFirstApply(t *testing.T) {
	port, routingPort := freePort(t), freePort(t)
	cfg := routedRunConfig(t, port)
	cfg.routing.port = routingPort
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg) }()

	get := func(port int, path string) int {
		deadline := time.Now().Add(5 * time.Second)
		for {
			resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(port) + path)
			if err == nil {
				resp.Body.Close()
				return resp.StatusCode
			}
			select {
			case err := <-done:
				t.Fatalf("run() exited early: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
			if time.Now().After(deadline) {
				t.Fatalf("GET :%d%s never answered: %v", port, path, err)
			}
		}
	}
	if got := get(routingPort, "/"); got != http.StatusServiceUnavailable {
		t.Fatalf("routing listener GET / before the first apply = %d, want %d (A2)", got, http.StatusServiceUnavailable)
	}
	if got := get(port, "/readyz"); got != http.StatusOK {
		t.Fatalf("GET /readyz before the first apply = %d, want %d (A2 leaves readiness alone)", got, http.StatusOK)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run() after cancel = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run() did not stop after cancel")
	}
}

// The hop to a member backend takes its identity and its trust root from the
// credential generation on this pod's own volume: the paths are compiled, so
// no argument redirects them to a CA the control plane chose.
func TestMemberBackendCredentialComesFromTheCompiledVolume(t *testing.T) {
	t.Parallel()
	vol, err := credvolume.For(memberCertPath, memberKeyPath, workloadclaims.MemberCAPath)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(workloadclaims.MemberCertDir, credvolume.PointerName)
	if got := vol.PointerPath(); got != want {
		t.Fatalf("compiled member volume pointer = %q, want %q", got, want)
	}
	identity, err := memberCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Lstat(want); statErr == nil {
		return
	}
	_, err = identity.Credential()
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) || pathErr.Path != want {
		t.Fatalf("memberCredentials().Credential() err = %v, want path error at %q", err, want)
	}
}

// The verifier this router weighs Trust Authority evidence with is the node's, and never
// a plaintext endpoint beyond this pod: its connections into the cluster are
// uncaptured, so such an endpoint could be a member pod.
func TestCheckVerifierEndpoint(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		endpoint string
		wantErr  bool
	}{
		"the node's socket":               {"unix:///run/c8s/workload-claims/attestation-api.sock", false},
		"this pod's loopback":             {"http://127.0.0.1:8400", false},
		"this pod's loopback, no port":    {"http://127.0.0.1", false},
		"this pod's loopback in brackets": {"http://[::1]:8400", false},
		"IPv4-mapped loopback":            {"http://[::ffff:127.0.0.1]:8400", false},
		"an https endpoint":               {"https://verifier.example:8400", false},
		"loopback as userinfo":            {"http://127.0.0.1@evil.example:8400", true},
		"loopback as a suffix domain":     {"http://127.0.0.1.evil.example:8400", true},
		"another address":                 {"http://10.43.0.9:8400", true},
		"a name, never resolved":          {"http://localhost:8400", true},
		"a reference nothing expands":     {"http://$(NODE_IP):8400", true},
		"an IPv6 address of another host": {"http://[fd00::9]:8400", true},
		"a path on loopback":              {"http://127.0.0.1:8400/evidence", true},
		"another scheme":                  {"ftp://127.0.0.1:8400", true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := checkVerifierEndpoint(tc.endpoint)
			if (err != nil) != tc.wantErr {
				t.Fatalf("checkVerifierEndpoint(%q) = %v, wantErr %v", tc.endpoint, err, tc.wantErr)
			}
		})
	}
}
