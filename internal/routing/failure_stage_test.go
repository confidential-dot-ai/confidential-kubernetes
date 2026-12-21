package routing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFailureStage(t *testing.T) {
	t.Parallel()
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"client went away", fmt.Errorf("round trip: %w", context.Canceled), "cancelled"},
		{"dial", fmt.Errorf("%w: %w", errBackendDial, dial), "dial"},
		{"handshake", fmt.Errorf("%w: %w", errBackendHandshake, errors.New("remote error: tls: bad certificate")), "handshake"},
		{"handshake timeout", fmt.Errorf("%w: %w", errBackendHandshake, context.DeadlineExceeded), "handshake"},
		{"router credential unreadable", fmt.Errorf("%w: %w", errRouterCredential, errors.New("routing: mesh credential: no leaf")), "credential"},
		{"connection closed under the request", io.ErrUnexpectedEOF, "exchange"},
		{"write on a pooled connection", &net.OpError{Op: "write", Net: "tcp", Err: errors.New("broken pipe")}, "exchange"},
	} {
		if got := failureStage(context.Background(), tc.err); got != tc.want {
			t.Errorf("%s: failureStage = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The idle timeout cancels the request as a client that leaves does; the
// stage must still blame the backend, at the step it stalled in.
func TestFailureStageOfAnIdleTimeout(t *testing.T) {
	t.Parallel()
	idle, stop := context.WithCancelCause(context.Background())
	stop(errIdle)
	left, leave := context.WithCancel(context.Background())
	leave()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want string
	}{
		{"backend stalled, step unknown", idle, context.Canceled, "idle"},
		{"exchange broke as the idle timeout fired", idle, io.ErrUnexpectedEOF, "idle"},
		{"backend stalled in the handshake", idle, fmt.Errorf("%w: %w", errBackendHandshake, context.Canceled), "handshake"},
		{"backend stalled on the dial", idle, fmt.Errorf("%w: %w", errBackendDial, context.Canceled), "dial"},
		{"client left during the handshake", left, fmt.Errorf("%w: %w", errBackendHandshake, context.Canceled), "cancelled"},
		{"client left", left, context.Canceled, "cancelled"},
	} {
		if got := failureStage(tc.ctx, tc.err); got != tc.want {
			t.Errorf("%s: failureStage = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A backend that takes a request and then sends nothing is "idle" at the idle
// timeout; a client that leaves the same request is "cancelled".
func TestStalledBackendAndDepartedClientLogDifferentStages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		client func() (context.Context, context.CancelFunc)
		want   string
	}{
		{"backend stalls past the idle timeout", func() (context.Context, context.CancelFunc) {
			return context.Background(), func() {}
		}, "backend request failed: idle"},
		{"client leaves", func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}, "backend request failed: cancelled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			web := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
			defer close(web.release)
			f.apply(t, simpleManifest(1, web.addr()))
			var logs syncBuffer
			f.proxy.log = slog.New(slog.NewTextHandler(&logs, nil))
			f.proxy.timeout = time.Second // long enough for the dial and handshake on a loaded runner
			ctx, leave := tc.client()
			defer leave()
			r := httptest.NewRequest(http.MethodGet, "/slow", nil).WithContext(ctx)
			r.Host = testHost
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); f.proxy.ServeHTTP(w, r) }()
			// The idle clock starts before the dial: a request that ends
			// before the backend has it must fail the test, not hang it.
			select {
			case <-web.entered:
			case <-done:
				go func() { <-web.entered }() // the handler may still arrive: let it through, so the server can close
				t.Fatalf("the request ended before the backend had it: %d, log %q", w.Code, logs.String())
			case <-time.After(10 * time.Second):
				go func() { <-web.entered }()
				t.Fatal("the backend never got the request")
			}
			if tc.want == "backend request failed: cancelled" {
				leave()
			}
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the request did not end")
			}
			if w.Code != http.StatusBadGateway {
				t.Fatalf("GET /slow = %d, want 502", w.Code)
			}
			if !strings.Contains(logs.String(), `msg="`+tc.want+`"`) {
				t.Fatalf("log = %q, want the message %q", logs.String(), tc.want)
			}
		})
	}
}

// syncBuffer is a log sink that a handler goroutine and the test both touch.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The stage is in the message, the one field every log pipeline keeps.
func TestBackendFailureLogsItsStage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		manifest func(t *testing.T, f *fixture) manifestSpec
		want     string
		status   int
	}{
		{"backend gone", func(t *testing.T, f *fixture) manifestSpec {
			b := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
			b.ts.Close()
			return simpleManifest(1, b.addr())
		}, "backend request failed: dial", http.StatusServiceUnavailable},
		{"backend under another mesh CA", func(t *testing.T, f *fixture) manifestSpec {
			return simpleManifest(1, startBackend(t, "web", issueLeaf(t, newCA(t, "other"), "web")).addr())
		}, "backend request failed: handshake", http.StatusBadGateway},
		{"address backend under a CA the route does not name", func(t *testing.T, _ *fixture) manifestSpec {
			b := startBackend(t, "admin", issueLeaf(t, newCA(t, "external"), "", "admin.ops.svc"), webPKI)
			return manifestSpec{revision: 1, hosts: map[string][]route{
				testHost: {addressRoute("/", "prefix", b.addr(), "admin.ops.svc", caPEM(newCA(t, "another")))},
			}}
		}, "backend request failed: handshake", http.StatusBadGateway},
		{"address backend gone", func(t *testing.T, _ *fixture) manifestSpec {
			external := newCA(t, "external")
			b := startBackend(t, "admin", issueLeaf(t, external, "", "admin.ops.svc"), webPKI)
			b.ts.Close()
			return manifestSpec{revision: 1, hosts: map[string][]route{
				testHost: {addressRoute("/", "prefix", b.addr(), "admin.ops.svc", caPEM(external))},
			}}
		}, "backend request failed: dial", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.apply(t, tc.manifest(t, f))
			var logs bytes.Buffer
			f.proxy.log = slog.New(slog.NewTextHandler(&logs, nil))
			w := f.get("/")
			wantBody := "backend unavailable\n"
			if tc.status == http.StatusServiceUnavailable {
				wantBody = string(unreachedBody)
			}
			if w.Code != tc.status || w.Body.String() != wantBody {
				t.Fatalf("GET / = %d %q, want %d %q", w.Code, w.Body.String(), tc.status, wantBody)
			}
			if !strings.Contains(logs.String(), `msg="`+tc.want+`"`) {
				t.Fatalf("log = %q, want the message %q", logs.String(), tc.want)
			}
		})
	}
}
