package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestRequestLoggerCallsNextAndPreservesStatus(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusTeapot)
		w.Write([]byte("body"))
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	RequestLogger(next).ServeHTTP(rec, req)

	if !called {
		t.Fatal("next handler was not called")
	}
	if rec.Code != http.StatusTeapot {
		t.Errorf("status = %d, want 418", rec.Code)
	}
	if rec.Body.String() != "body" {
		t.Errorf("body = %q, want body", rec.Body.String())
	}
}

func TestRequestLoggerDefaultStatusOK(t *testing.T) {
	// A handler that writes without an explicit WriteHeader defaults to 200.
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	RequestLogger(next).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

func TestStatusWriterCapturesCode(t *testing.T) {
	rec := httptest.NewRecorder()
	sw := &statusWriter{ResponseWriter: rec, status: http.StatusOK}
	sw.WriteHeader(http.StatusNotFound)

	if sw.status != http.StatusNotFound {
		t.Errorf("captured status = %d, want 404", sw.status)
	}
	if rec.Code != http.StatusNotFound {
		t.Errorf("underlying status = %d, want 404", rec.Code)
	}
}

func TestRequestLoggerOmitsRawPathQueryAndMethod(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	r := chi.NewRouter()
	r.Use(RequestLogger)
	r.Get("/items/{id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	for _, tc := range []struct {
		method     string
		target     string
		wantRoute  string
		wantMethod string
	}{
		{http.MethodGet, "/items/CANARY_ID?q=CANARY_Q", `route=/items/{id}`, `method=GET`},
		{"CANARY_M", "/CANARY_P?q=CANARY_Q", `route=unmatched`, `method=OTHER`},
	} {
		buf.Reset()
		req := httptest.NewRequest(tc.method, tc.target, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		got := buf.String()
		if !strings.Contains(got, tc.wantRoute) {
			t.Errorf("%s %s log = %q, want %q", tc.method, tc.target, got, tc.wantRoute)
		}
		if !strings.Contains(got, tc.wantMethod) {
			t.Errorf("%s %s log = %q, want %q", tc.method, tc.target, got, tc.wantMethod)
		}
		if strings.Contains(got, "CANARY") {
			t.Errorf("%s %s log leaked request data: %q", tc.method, tc.target, got)
		}
	}
}

func TestErrorClassAndNewErrorLog(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, "unknown"},
		{"conn_refused", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, "connection_refused"},
		{"conn_reset", syscall.ECONNRESET, "connection_reset"},
		{"broken_pipe", syscall.EPIPE, "connection_reset"},
		{"canceled", context.Canceled, "canceled"},
		{"deadline", context.DeadlineExceeded, "timeout"},
		{"eof", io.ErrUnexpectedEOF, "eof"},
		{"dns", &net.DNSError{Name: "CANARY.invalid"}, "dns"},
		{"max_bytes", &http.MaxBytesError{Limit: 10}, "response_too_large"},
		{"protocol", http.ErrNotSupported, "protocol"},
		{"unknown", errors.New("CANARY secret text"), "unknown"},
	} {
		if got := ErrorClass(tc.err); got != tc.want {
			t.Errorf("%s: ErrorClass = %q, want %q", tc.name, got, tc.want)
		}
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	el := NewErrorLog(logger)
	el.Print("http: panic serving 127.0.0.1:1234: CANARY_PANIC\nCANARY_LINE2\ngoroutine 1 [running]:\nmain.handler()\n\t/app/main.go:10")
	el.Print("http: panic serving 127.0.0.1:1234: CANARY_NO_STACK\nCANARY_ONLY_MSG")
	el.Print("http: proxy error: invalid method \"CANARY M\"")
	el.Print("httputil: ReverseProxy read error during body copy: CANARY_BODY")
	el.Print("http: URL query contains semicolon CANARY_Q")
	got := buf.String()
	if strings.Contains(got, "CANARY") || strings.Contains(got, "127.0.0.1") {
		t.Fatalf("NewErrorLog leaked raw message: %q", got)
	}
	for _, want := range []string{"http server panic", "main.handler()", "/app/main.go:10", "reverse proxy error", "error_class=protocol", "reverse proxy copy error", "http server error", "error_class=unknown"} {
		if !strings.Contains(got, want) {
			t.Errorf("NewErrorLog output %q missing %q", got, want)
		}
	}
}
