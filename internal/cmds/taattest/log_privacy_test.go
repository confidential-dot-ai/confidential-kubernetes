package taattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/server"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

type syncLogBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncLogBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncLogBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestRouterLogPrivacy exercises every router logging path at Debug level with
// synthetic canary tokens in the method, path, query, Host, and headers, and
// fails if any canary reaches slog or stdlib log output.
func TestRouterLogPrivacy(t *testing.T) {
	var buf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	prevSlog := slog.Default()
	slog.SetDefault(logger)
	t.Cleanup(func() { slog.SetDefault(prevSlog) })

	prevLogOut := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prevLogOut) })

	ca, err := issuer.NewCA("mesh", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	routerDigest := bytes.Repeat([]byte{0x42}, sha256.Size)
	otherDigest := bytes.Repeat([]byte{0x99}, sha256.Size)
	routerLeaf := namedLeafUnder(t, ca, "router", routerDigest)

	// 1. Failing backend (closed before requests arrive).
	deadBackend := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	testutil.ServeMeshBackend(deadBackend, namedLeafUnder(t, ca, "dead", routerDigest))
	deadBackend.StartTLS()
	deadAddr := strings.TrimPrefix(deadBackend.URL, "https://")
	deadBackend.Close()

	// 2. Hanging backend for client-abort tests.
	abortEntered := make(chan struct{}, 4)
	abortExited := make(chan struct{}, 4)
	abortRelease := make(chan struct{})
	hangBackend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { abortExited <- struct{}{} }()
		abortEntered <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-abortRelease:
		}
	}))
	testutil.ServeMeshBackend(hangBackend, namedLeafUnder(t, ca, "hang", routerDigest))
	hangBackend.StartTLS()
	t.Cleanup(func() {
		close(abortRelease)
		hangBackend.Close()
	})
	hangAddr := strings.TrimPrefix(hangBackend.URL, "https://")

	// 3. Backend stamped under a different allowlist digest (B8 mismatch).
	mismatchBackend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	testutil.ServeMeshBackend(mismatchBackend, namedLeafUnder(t, ca, "mismatch", otherDigest))
	mismatchBackend.StartTLS()
	t.Cleanup(mismatchBackend.Close)
	mismatchAddr := strings.TrimPrefix(mismatchBackend.URL, "https://")

	// 4. Backend returning a mismatched 101 Switching Protocols to exercise
	// ReverseProxy's upgrade-protocol error path, which quotes Upgrade values.
	upgradeBackend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "other")
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	testutil.ServeMeshBackend(upgradeBackend, namedLeafUnder(t, ca, "upgrade", routerDigest))
	upgradeBackend.StartTLS()
	t.Cleanup(upgradeBackend.Close)
	upgradeAddr := strings.TrimPrefix(upgradeBackend.URL, "https://")

	routerIdentity, meshDir := publishedMeshIdentity(t, routerLeaf, ca)
	state := routing.NewState(routing.StateConfig{
		Reserved: defaultReservedPaths,
		MeshCAs:  routerIdentity.MeshCAs,
	})
	transports := routing.NewTransports(routing.TransportConfig{
		MeshIdentity: routerIdentity.Credential,
		Logger:       logger,
	})
	bindings := NewBindings()
	proxy := routing.NewProxy(routing.ProxyConfig{
		State:      state,
		Transports: transports,
		Bindings:   bindings,
		Logger:     logger,
	})

	// Sign and apply a manifest mapping Host "canary.h" to all four backends.
	opKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := certutil.MarshalECKeyPEM(opKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := operatorauth.NewSignerFromKeyPEM(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := json.Marshal(map[string]any{
		"schema":        routes.Schema,
		"revision":      1,
		"notBefore":     "2020-01-01T00:00:00Z",
		"maxAgeSeconds": 3600,
		"hosts": map[string]any{
			"canary.h": map[string]any{
				"routes": []any{
					map[string]any{"path": "/dead", "match": "prefix", "backend": map[string]string{"address": deadAddr, "workload": "dead"}},
					map[string]any{"path": "/hang", "match": "prefix", "backend": map[string]string{"address": hangAddr, "workload": "hang"}},
					map[string]any{"path": "/mismatch", "match": "prefix", "backend": map[string]string{"address": mismatchAddr, "workload": "mismatch"}},
					map[string]any{"path": "/upgrade", "match": "prefix", "backend": map[string]string{"address": upgradeAddr, "workload": "upgrade"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := signer.Authorization(http.MethodPut, routes.Path, manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	env := routes.Envelope{Manifest: manifestBytes, Token: strings.TrimPrefix(auth, "Bearer ")}
	if _, err := state.Accept(env, []*ecdsa.PublicKey{&opKey.PublicKey}); err != nil {
		t.Fatalf("Accept manifest: %v", err)
	}

	srv := NewServer(Config{
		Logger:               logger,
		Evidence:             fixedEvidence{},
		FrontDoorMode:        types.FrontDoorModeTA,
		ServingCertFile:      volumeFile(meshDir, "tls.crt"),
		MeshIdentityCertFile: volumeFile(meshDir, "tls.crt"),
		MeshIdentityKeyFile:  volumeFile(meshDir, "tls.key"),
		MeshIdentityCAFile:   volumeFile(meshDir, "ca.crt"),
		Routes:               proxy,
		Bindings:             bindings,
	})
	attestTS := httptest.NewUnstartedServer(srv.Handler())
	attestTS.Config.ErrorLog = server.NewErrorLog(logger)
	attestTS.Start()
	t.Cleanup(attestTS.Close)

	relayTS := httptest.NewUnstartedServer(srv.RelayHandler())
	relayTS.Config.ErrorLog = server.NewErrorLog(logger)
	relayTS.Start()
	t.Cleanup(relayTS.Close)

	holder, sessionID := establishSession(t, attestTS.URL, bytes.Repeat([]byte{0x11}, nonceBytes))

	hostHeaders := func(extra ...types.HeaderField) []types.HeaderField {
		return append([]types.HeaderField{
			{Name: "Host", Value: "canary.h"},
			{Name: "X-CANARY-HDR", Value: "CANARY_VAL"},
		}, extra...)
	}

	// --- Tunnel scenarios ---

	// Failing backend via tunnel.
	if reply := tunnel(t, attestTS.URL, holder, sessionID, types.TunnelRequest{
		Method:  http.MethodPost,
		Path:    "/dead/CANARY_P?q=CANARY_Q",
		Headers: hostHeaders(),
		Body:    []byte("CANARY_BODY"),
	}); reply.Status != http.StatusServiceUnavailable {
		t.Fatalf("tunnel failing backend status = %d, want 503", reply.Status)
	}

	// Client abort via tunnel.
	{
		sealed := sealTunnelRequest(t, holder, types.TunnelRequest{
			Method:  http.MethodGet,
			Path:    "/hang/CANARY_P?q=CANARY_Q",
			Headers: hostHeaders(),
		})
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, attestTS.URL+tunnelEndpoint, bytes.NewReader(sealed.Body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(sessionHeader, sessionID)
		req.Header.Set("Content-Type", "application/octet-stream")
		done := make(chan struct{})
		go func() {
			defer close(done)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
		select {
		case <-abortEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("tunnel client-abort request did not reach backend")
		}
		cancel()
		<-done
		select {
		case <-abortExited:
		case <-time.After(5 * time.Second):
			t.Fatal("client-abort backend did not exit")
		}
	}

	// Allowlist-digest mismatch via tunnel.
	if reply := tunnel(t, attestTS.URL, holder, sessionID, types.TunnelRequest{
		Method:  http.MethodGet,
		Path:    "/mismatch/CANARY_P?q=CANARY_Q",
		Headers: hostHeaders(),
	}); reply.Status != http.StatusBadGateway {
		t.Fatalf("tunnel digest mismatch status = %d, want 502", reply.Status)
	}

	// Invalid method "CANARY M" via tunnel.
	if reply := tunnel(t, attestTS.URL, holder, sessionID, types.TunnelRequest{
		Method:  "CANARY M",
		Path:    "/dead/CANARY_P?q=CANARY_Q",
		Headers: hostHeaders(),
	}); reply.Status != http.StatusBadRequest {
		t.Fatalf("tunnel invalid method status = %d, want 400", reply.Status)
	}

	// Invalid header name "CANARY H:" via tunnel.
	if reply := tunnel(t, attestTS.URL, holder, sessionID, types.TunnelRequest{
		Method:  http.MethodGet,
		Path:    "/dead/CANARY_P?q=CANARY_Q",
		Headers: hostHeaders(types.HeaderField{Name: "CANARY H:", Value: "CANARY_V"}),
	}); reply.Status != http.StatusBadRequest {
		t.Fatalf("tunnel invalid header name status = %d, want 400", reply.Status)
	}

	// Upgrade header (valid UTF-8) via tunnel: refused with sealed 400.
	if reply := tunnel(t, attestTS.URL, holder, sessionID, types.TunnelRequest{
		Method:  http.MethodGet,
		Path:    "/upgrade/CANARY_P?q=CANARY_Q",
		Headers: hostHeaders(types.HeaderField{Name: "Upgrade", Value: "CANARY_UPGRADE"}),
	}); reply.Status != http.StatusBadRequest {
		t.Fatalf("tunnel Upgrade status = %d, want 400", reply.Status)
	}

	// Upgrade: CANARY\x80 via tunnel: non-UTF-8 CBOR text is refused with sealed 400 channel_error.
	{
		sealed := sealTunnelRequest(t, holder, types.TunnelRequest{
			Method:  http.MethodGet,
			Path:    "/upgrade/CANARY_P?q=CANARY_Q",
			Headers: hostHeaders(types.HeaderField{Name: "Upgrade", Value: "CANARY\x80"}),
		})
		httpResp := postTunnelBody(t, attestTS.URL, sessionID, sealed.Body)
		defer httpResp.Body.Close()
		_, _, err := sealed.OpenResponse(httpResp.Body)
		var refusal *overenc.RefusalError
		if !errors.As(err, &refusal) || refusal.Status != http.StatusBadRequest || refusal.Code != types.ErrorCodeChannelError {
			t.Fatalf("tunnel non-UTF-8 Upgrade = %v, want sealed 400 channel_error", err)
		}
	}

	// --- Plain routing listener scenarios ---

	plainReq := func(ctx context.Context, target string, extra map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx)
		r.Host = "canary.h"
		r.Header.Set("X-CANARY-HDR", "CANARY_VAL")
		for k, v := range extra {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		return w
	}

	// Failing backend via plain listener.
	if w := plainReq(context.Background(), "/dead/CANARY_P?q=CANARY_Q", nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("plain failing backend status = %d, want 503", w.Code)
	}

	// Client abort via plain listener.
	{
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			plainReq(ctx, "/hang/CANARY_P?q=CANARY_Q", nil)
		}()
		select {
		case <-abortEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("plain client-abort request did not reach backend")
		}
		cancel()
		<-done
		select {
		case <-abortExited:
		case <-time.After(5 * time.Second):
			t.Fatal("client-abort backend did not exit")
		}
	}

	// Allowlist-digest mismatch via plain listener.
	if w := plainReq(context.Background(), "/mismatch/CANARY_P?q=CANARY_Q", nil); w.Code != http.StatusBadGateway {
		t.Fatalf("plain digest mismatch status = %d, want 502", w.Code)
	}

	// Upgrade: CANARY\x80 via plain listener.
	if w := plainReq(context.Background(), "/upgrade/CANARY_P?q=CANARY_Q", map[string]string{
		"Connection": "Upgrade",
		"Upgrade":    "CANARY\x80",
	}); w.Code != http.StatusBadGateway {
		t.Fatalf("plain Upgrade mismatch status = %d, want 502", w.Code)
	}

	// Bound connection refused (Debug log in boundConnection.refuse).
	if err := bindings.bind("conn-canary", "client:1", lbHandshake{
		bound: routing.Binding{RouteDigest: [sha256.Size]byte{0x01}, RouterDigest: string(routerDigest)},
	}); err != nil {
		t.Fatal(err)
	}
	if w := plainReq(context.Background(), "/dead/CANARY_P?q=CANARY_Q", map[string]string{
		routing.ConnectionHeader: "conn-canary",
	}); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("plain bound refusal status = %d, want 503", w.Code)
	}

	// --- Outer :8800 and relay :8803 unknown paths ---

	for _, url := range []string{
		attestTS.URL + "/.well-known/c8s/CANARY_O?q=CANARY_Q",
		relayTS.URL + "/relay/CANARY_O?q=CANARY_Q",
	} {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "canary.h"
		req.Header.Set("X-CANARY-HDR", "CANARY_VAL")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	// Verify the relevant log paths actually emitted operational telemetry
	// (matched route patterns, HTTP status codes, refusal codes, stages, error
	// classes), and that none contain any canary token.
	got := buf.String()
	for _, want := range []string{
		"route=unmatched status=404",
		"backend forward failed",
		"backend request failed",
		"backend request refused",
		"bound request refused",
		"tunnel response error",
		"tunnel request refused",
		"status=400",
		"status=502",
		"status=503",
		"code=channel_error",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("captured logs missing expected entry %q:\n%s", want, got)
		}
	}
	if strings.Contains(strings.ToUpper(got), "CANARY") || strings.Contains(strings.ToLower(got), "canary.h") {
		t.Fatalf("router logs leaked request canary:\n%s", got)
	}
}
