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
	"strings"
	"testing"
)

func TestFailureStage(t *testing.T) {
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
		if got := failureStage(tc.err); got != tc.want {
			t.Errorf("%s: failureStage = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The stage is in the message, the one field every log pipeline keeps.
func TestBackendFailureLogsItsStage(t *testing.T) {
	for _, tc := range []struct {
		name     string
		manifest func(t *testing.T, f *fixture) manifestSpec
		want     string
	}{
		{"backend gone", func(t *testing.T, f *fixture) manifestSpec {
			b := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
			b.ts.Close()
			return simpleManifest(1, b.addr())
		}, "backend request failed: dial"},
		{"backend under another mesh CA", func(t *testing.T, f *fixture) manifestSpec {
			return simpleManifest(1, startBackend(t, "web", issueLeaf(t, newCA(t, "other"), "web")).addr())
		}, "backend request failed: handshake"},
		{"address backend under a CA the route does not name", func(t *testing.T, _ *fixture) manifestSpec {
			b := startBackend(t, "admin", issueLeaf(t, newCA(t, "external"), "", "admin.ops.svc"), webPKI)
			return manifestSpec{revision: 1, hosts: map[string][]route{
				testHost: {addressRoute("/", "prefix", b.addr(), "admin.ops.svc", caPEM(newCA(t, "another")))},
			}}
		}, "backend request failed: handshake"},
		{"address backend gone", func(t *testing.T, _ *fixture) manifestSpec {
			external := newCA(t, "external")
			b := startBackend(t, "admin", issueLeaf(t, external, "", "admin.ops.svc"), webPKI)
			b.ts.Close()
			return manifestSpec{revision: 1, hosts: map[string][]route{
				testHost: {addressRoute("/", "prefix", b.addr(), "admin.ops.svc", caPEM(external))},
			}}
		}, "backend request failed: dial"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.apply(t, tc.manifest(t, f))
			var logs bytes.Buffer
			f.proxy.log = slog.New(slog.NewTextHandler(&logs, nil))
			if w := f.get("/"); w.Code != http.StatusBadGateway || w.Body.String() != "backend unavailable\n" {
				t.Fatalf("GET / = %d %q, want 502 backend unavailable", w.Code, w.Body.String())
			}
			if !strings.Contains(logs.String(), `msg="`+tc.want+`"`) {
				t.Fatalf("log = %q, want the message %q", logs.String(), tc.want)
			}
		})
	}
}
