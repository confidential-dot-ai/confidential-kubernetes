package taattest

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestRelayReusesTheConnectionToTheOwner: sequential relayed requests share
// one connection to the owner.
func TestRelayReusesTheConnectionToTheOwner(t *testing.T) {
	var dials atomic.Int32
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", echoBackend)
	b := newTunedReplica(t, n, "192.0.2.2", noBackend(t), func(s *Server) {
		s.relay = tunnelClient(func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return n.dial(ctx, network, addr)
		})
	})
	holder, session := establishSession(t, a.public.URL, testNonce(t))

	for i := range 3 {
		resp := tunnelGET(t, b.public.URL, holder, session)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("relayed tunnel %d = %d, want 200", i, resp.StatusCode)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("3 relayed requests dialled the owner %d times, want 1", got)
	}
}

// TestRelayReusesAConnectionIdlePastTheOwnersIODeadline: the tunnel I/O
// deadlines the owner sets on a relayed request do not outlive it, so a pooled
// connection idle for longer still carries the next one.
func TestRelayReusesAConnectionIdlePastTheOwnersIODeadline(t *testing.T) {
	const ioTimeout = 50 * time.Millisecond
	var dials atomic.Int32
	n := newRelayNet()
	a := newTunedReplica(t, n, "192.0.2.1", echoBackend, func(s *Server) { s.cfg.TunnelIOTimeout = ioTimeout })
	b := newTunedReplica(t, n, "192.0.2.2", noBackend(t), func(s *Server) {
		s.relay = tunnelClient(func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return n.dial(ctx, network, addr)
		})
	})
	holder, session := establishSession(t, a.public.URL, testNonce(t))

	for i := range 2 {
		if i > 0 {
			time.Sleep(3 * ioTimeout)
		}
		resp := tunnelGET(t, b.public.URL, holder, session)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("relayed tunnel %d = %d, want 200", i, resp.StatusCode)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("2 relayed requests dialled the owner %d times, want 1", got)
	}
}

// expiringConn is a connection whose leaves expire at notAfter.
type expiringConn struct {
	net.Conn
	notAfter time.Time
}

func (c expiringConn) NotAfter() time.Time { return c.notAfter }

// TestRelayTransportRetiresConnectionsAtTheirNotAfter: no request is sent on a
// connection once a leaf its handshake authenticated has expired.
func TestRelayTransportRetiresConnectionsAtTheirNotAfter(t *testing.T) {
	tests := []struct {
		name      string
		lifetime  time.Duration
		wantDials int32
	}{
		{name: "valid leaves", lifetime: time.Hour, wantDials: 1},
		{name: "expired leaves", lifetime: 0, wantDials: 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "ok")
			}))
			t.Cleanup(owner.Close)
			var dials atomic.Int32
			client := tunnelClient(func(ctx context.Context, network, addr string) (net.Conn, error) {
				dials.Add(1)
				conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return expiringConn{Conn: conn, notAfter: time.Now().Add(tc.lifetime)}, nil
			})

			for i := range 3 {
				resp, err := client.Get(owner.URL)
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			if got := dials.Load(); got != tc.wantDials {
				t.Fatalf("3 requests dialled %d times, want %d", got, tc.wantDials)
			}
		})
	}
}
