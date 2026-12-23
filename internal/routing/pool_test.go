package routing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

func TestTransportBoundsBackendConnections(t *testing.T) {
	t.Parallel()
	b := routes.Backend{Address: "web.apps.svc:8443", Workload: "web"}
	for _, tc := range []struct {
		name string
		max  int
		want int
	}{
		{"default", 0, DefaultMaxConnsPerHost},
		{"configured", 8, 8},
	} {
		tr := NewTransports(TransportConfig{MaxConnsPerHost: tc.max}).For(b)
		if tr.MaxConnsPerHost != tc.want || tr.MaxIdleConnsPerHost != tc.want {
			t.Errorf("%s: MaxConnsPerHost %d, MaxIdleConnsPerHost %d, want both %d", tc.name, tr.MaxConnsPerHost, tr.MaxIdleConnsPerHost, tc.want)
		}
	}
}

func TestBackendUnreached(t *testing.T) {
	t.Parallel()
	handshake := func(err error) error { return fmt.Errorf("%w: %w", errBackendHandshake, err) }
	for _, tc := range []struct {
		name  string
		stage string
		err   error
		want  bool
	}{
		{"dial refused", "dial", fmt.Errorf("%w: %w", errBackendDial, syscall.ECONNREFUSED), true},
		{"no connection within the wait", "busy", context.Canceled, true},
		{"handshake timeout", "handshake", handshake(context.DeadlineExceeded), true},
		{"handshake closed by the backend", "handshake", handshake(io.EOF), true},
		{"handshake reset", "handshake", handshake(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}), true},
		{"backend refused the router's leaf", "handshake", handshake(&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}), false},
		{"router refused the backend's leaf", "handshake", handshake(errors.New("routing: backend leaf names workload \"db\"")), false},
		{"exchange broke", "exchange", io.ErrUnexpectedEOF, false},
		{"backend stalled", "idle", context.Canceled, false},
		{"router credential", "credential", errRouterCredential, false},
	} {
		if got := backendUnreached(tc.stage, tc.err); got != tc.want {
			t.Errorf("%s: backendUnreached = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFailureStageOfAConnectionWait(t *testing.T) {
	t.Parallel()
	busy, stop := context.WithCancelCause(context.Background())
	stop(errBackendBusy)
	if got := failureStage(busy, context.Canceled); got != "busy" {
		t.Errorf("failureStage = %q, want busy", got)
	}
}

func TestForwardAnswersAnUnreachedBackendWith503(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	b := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
	b.ts.Close()
	f.apply(t, simpleManifest(1, b.addr()))
	sealedHost := []types.HeaderField{{Name: "Host", Value: testHost}}
	resp, err := f.proxy.Forward(outerRequest(testHost), types.TunnelRequest{Method: http.MethodGet, Path: "/", Headers: sealedHost}, f.bound(t))
	if err != nil {
		t.Fatalf("Forward = %v, want a response", err)
	}
	body, _ := io.ReadAll(resp.Body)
	want := []types.HeaderField{{Name: "Content-Type", Value: "application/json"}, {Name: "Retry-After", Value: "1"}}
	if resp.Head.Status != http.StatusServiceUnavailable || fmt.Sprint(resp.Head.Headers) != fmt.Sprint(want) || string(body) != string(unreachedBody) {
		t.Fatalf("Forward = %d %v %q, want 503 %v %q", resp.Head.Status, resp.Head.Headers, body, want, unreachedBody)
	}
}

// slowHandshakeListener delays each connection's first read, the backend's
// read of the ClientHello, and records the most connections open at once.
type slowHandshakeListener struct {
	net.Listener
	delay      time.Duration
	open, peak atomic.Int64
}

func (l *slowHandshakeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	n := l.open.Add(1)
	for p := l.peak.Load(); n > p && !l.peak.CompareAndSwap(p, n); p = l.peak.Load() {
	}
	return &slowHandshakeConn{Conn: c, l: l}, nil
}

type slowHandshakeConn struct {
	net.Conn
	l       *slowHandshakeListener
	slept   sync.Once
	closing sync.Once
}

func (c *slowHandshakeConn) Read(p []byte) (int, error) {
	c.slept.Do(func() { time.Sleep(c.l.delay) })
	return c.Conn.Read(p)
}

func (c *slowHandshakeConn) Close() error {
	c.closing.Do(func() { c.l.open.Add(-1) })
	return c.Conn.Close()
}

// A burst far over the pool's bound never opens more connections than the
// bound and never gets 502: requests wait for a pooled connection, and those
// that get none within the wait get 503 with Retry-After.
func TestBurstOverASlowHandshakeGetsNoBadGateway(t *testing.T) {
	t.Parallel()
	const (
		maxConns = 4
		burst    = 64
	)
	for _, tc := range []struct {
		name       string
		delay      time.Duration
		wait       time.Duration
		wantStatus int
	}{
		{"connections free up within the wait", 50 * time.Millisecond, connWait, http.StatusOK},
		{"handshakes outlast the wait", 500 * time.Millisecond, 100 * time.Millisecond, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.transports = NewTransports(TransportConfig{MeshIdentity: f.identity.Credential, MaxConnsPerHost: maxConns})
			f.proxy.transports = f.transports
			f.proxy.connWait = tc.wait
			f.proxy.log = slog.New(slog.DiscardHandler)
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("web"))
			}))
			testutil.ServeMeshBackend(ts, issueLeaf(t, f.mesh, "web"))
			listener := &slowHandshakeListener{Listener: ts.Listener, delay: tc.delay}
			ts.Listener = listener
			ts.StartTLS()
			t.Cleanup(ts.Close)
			f.apply(t, simpleManifest(1, ts.Listener.Addr().String()))

			var wg sync.WaitGroup
			answers := make([]*httptest.ResponseRecorder, burst)
			for i := range answers {
				wg.Go(func() { answers[i] = f.get("/") })
			}
			wg.Wait()
			for i, w := range answers {
				if w.Code != tc.wantStatus {
					t.Fatalf("request %d = %d %q, want %d", i, w.Code, w.Body.String(), tc.wantStatus)
				}
				if w.Code == http.StatusServiceUnavailable && (w.Header().Get("Retry-After") != "1" || w.Body.String() != string(unreachedBody)) {
					t.Fatalf("request %d = 503 Retry-After %q %q, want Retry-After 1 and the JSON error", i, w.Header().Get("Retry-After"), w.Body.String())
				}
			}
			if peak := listener.peak.Load(); peak > maxConns {
				t.Fatalf("backend saw %d connections at once, want at most %d", peak, maxConns)
			}
		})
	}
}
