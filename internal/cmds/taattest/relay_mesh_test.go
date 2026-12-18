package taattest

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// newMeshReplica is newReplica behind a mesh endpoint that presents leaf; it
// reaches its peers through routing.ReplicaDialer under leaf.
func newMeshReplica(t *testing.T, n *relayNet, addr string, mesh *issuer.CA, leaf tls.Certificate, backend backendFunc) *replica {
	t.Helper()
	identity, _ := publishedMeshIdentity(t, leaf, mesh)
	dial := routing.ReplicaDialer(identity.Credential)
	r := newTunedReplica(t, n, addr, backend, func(s *Server) {
		toListener := func(ctx context.Context, network, addr string) (net.Conn, error) {
			listener, err := n.listenerAt(addr)
			if err != nil {
				return nil, err
			}
			return dial(ctx, network, listener)
		}
		s.relay = tunnelClient(toListener)
		s.peers.client = tagClient(toListener)
	})
	n.serveMesh(t, r, leaf)
	return r
}

// serveMesh puts a mesh endpoint at r's address: it ends armTLS with leaf, as
// a pod's mesh endpoint does, and passes the plain stream to r's relay
// listener.
func (n *relayNet) serveMesh(t *testing.T, r *replica, leaf tls.Certificate) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{leaf},
		NextProtos:   []string{armtls.MeshALPN},
		ClientAuth:   tls.RequireAnyClientCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	relay := r.relay.Listener.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go pipe(conn, relay)
		}
	}()
	n.mu.Lock()
	defer n.mu.Unlock()
	n.listeners[r.addr] = ln.Addr().String()
}

// pipe copies conn to and from a connection to addr until either side ends.
func pipe(conn net.Conn, addr string) {
	defer conn.Close()
	plain, err := net.Dial("tcp", addr)
	if err != nil {
		return
	}
	defer plain.Close()
	go func() { _, _ = io.Copy(plain, conn) }()
	_, _ = io.Copy(conn, plain)
}

// tunnelGET posts a GET sealed under holder's session to base.
func tunnelGET(t *testing.T, base string, holder *overenc.Holder, session string) *http.Response {
	t.Helper()
	return postAs(context.Background(), t, base, session, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body)
}

// TestRelayNeedsTheOwnerToNameTheRoutersWorkload: a replica relays to an owner
// whose mesh leaf names its own workload, under any allowlist, and answers a
// session any other mesh member owns with 401 at once, sending it nothing.
func TestRelayNeedsTheOwnerToNameTheRoutersWorkload(t *testing.T) {
	tests := []struct {
		name        string
		ownerLeaf   func(mesh *issuer.CA) tls.Certificate
		wantStatus  int
		wantRelayed int32
	}{
		{
			name:        "same workload",
			ownerLeaf:   func(mesh *issuer.CA) tls.Certificate { return namedLeaf(t, mesh, "c8s-router-1") },
			wantStatus:  http.StatusOK,
			wantRelayed: 1,
		},
		{
			name: "same workload, another allowlist",
			ownerLeaf: func(mesh *issuer.CA) tls.Certificate {
				return namedLeafUnder(t, mesh, "c8s-router-1", bytes.Repeat([]byte{0x09}, 32))
			},
			wantStatus:  http.StatusOK,
			wantRelayed: 1,
		},
		{
			name:       "another workload",
			ownerLeaf:  func(mesh *issuer.CA) tls.Certificate { return namedLeaf(t, mesh, "c8s-router-2") },
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "unstamped owner",
			ownerLeaf:  func(mesh *issuer.CA) tls.Certificate { return namedLeaf(t, mesh, "") },
			wantStatus: http.StatusUnauthorized,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mesh := newTestMeshCA(t)
			n := newRelayNet()
			a := newMeshReplica(t, n, "192.0.2.1", mesh, tc.ownerLeaf(mesh), echoBackend)
			b := newMeshReplica(t, n, "192.0.2.2", mesh, namedLeaf(t, mesh, "c8s-router-1"), noBackend(t))
			holder, session := establishSession(t, a.public.URL, testNonce(t))

			resp := tunnelGET(t, b.public.URL, holder, session)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("relayed tunnel = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			if got := a.relayed.Load(); got != tc.wantRelayed {
				t.Fatalf("owner received %d relayed requests, want %d", got, tc.wantRelayed)
			}
		})
	}
}

// TestRelayWaitsForASilentPeerBesideAnotherWorkload: a mesh member under
// another workload does not end the wait for a replica that has not answered.
func TestRelayWaitsForASilentPeerBesideAnotherWorkload(t *testing.T) {
	mesh := newTestMeshCA(t)
	n := newRelayNet()
	a := newMeshReplica(t, n, "192.0.2.1", mesh, namedLeaf(t, mesh, "c8s-router-2"), echoBackend)
	b := newMeshReplica(t, n, "192.0.2.2", mesh, namedLeaf(t, mesh, "c8s-router-1"), noBackend(t))
	n.mu.Lock()
	n.answer = append(n.answer, netip.MustParseAddr("192.0.2.9"))
	n.mu.Unlock()
	holder, session := establishSession(t, a.public.URL, testNonce(t))

	resp := tunnelGET(t, b.public.URL, holder, session)
	if resp.StatusCode != http.StatusServiceUnavailable || responseCode(t, resp) != types.ErrorCodeTunnelBusy {
		t.Fatalf("relayed tunnel = %d, want 503 %s", resp.StatusCode, types.ErrorCodeTunnelBusy)
	}
}

// TestRelayRefusesAKnownOwnerThatChangedWorkload: an owner whose mesh leaf
// names another workload gets nothing once a new connection or a peer refresh
// sees that leaf, and the request gets 401 at once. Until then, the pooled
// connection authenticated before the change carries requests.
func TestRelayRefusesAKnownOwnerThatChangedWorkload(t *testing.T) {
	tests := []struct {
		name   string
		notice func(t *testing.T, b *replica)
	}{
		{name: "new connection", notice: func(_ *testing.T, b *replica) { b.srv.relay.CloseIdleConnections() }},
		{name: "peer refresh", notice: func(t *testing.T, b *replica) { b.awaitRefresh(t) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mesh := newTestMeshCA(t)
			n := newRelayNet()
			a := newMeshReplica(t, n, "192.0.2.1", mesh, namedLeaf(t, mesh, "c8s-router-1"), echoBackend)
			b := newMeshReplica(t, n, "192.0.2.2", mesh, namedLeaf(t, mesh, "c8s-router-1"), noBackend(t))
			holder, session := establishSession(t, a.public.URL, testNonce(t))
			if resp := tunnelGET(t, b.public.URL, holder, session); resp.StatusCode != http.StatusOK {
				t.Fatalf("relayed tunnel = %d, want 200", resp.StatusCode)
			}

			n.serveMesh(t, a, namedLeaf(t, mesh, "c8s-router-2"))
			if resp := tunnelGET(t, b.public.URL, holder, session); resp.StatusCode != http.StatusOK {
				t.Fatalf("relayed tunnel on the pooled connection = %d, want 200", resp.StatusCode)
			}
			tc.notice(t, b)

			resp := tunnelGET(t, b.public.URL, holder, session)
			if resp.StatusCode != http.StatusUnauthorized || responseCode(t, resp) != types.ErrorCodeChannelError {
				t.Fatalf("relayed tunnel = %d, want 401 %s", resp.StatusCode, types.ErrorCodeChannelError)
			}
			if got := a.relayed.Load(); got != 2 {
				t.Fatalf("owner received %d relayed requests, want 2", got)
			}
		})
	}
}

// TestRelayPoolRetiresWithTheMeshLeaves: the pool is replaced no later than
// the expiry of the leaves a relayed request's handshake authenticated.
func TestRelayPoolRetiresWithTheMeshLeaves(t *testing.T) {
	mesh := newTestMeshCA(t)
	n := newRelayNet()
	ownerLeaf := namedLeaf(t, mesh, "c8s-router-1")
	routerLeaf := namedLeaf(t, mesh, "c8s-router-1")
	a := newMeshReplica(t, n, "192.0.2.1", mesh, ownerLeaf, echoBackend)
	b := newMeshReplica(t, n, "192.0.2.2", mesh, routerLeaf, noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	if resp := tunnelGET(t, b.public.URL, holder, session); resp.StatusCode != http.StatusOK {
		t.Fatalf("relayed tunnel = %d, want 200", resp.StatusCode)
	}

	pool := b.srv.relay.Transport.(*relayTransport)
	pool.mu.Lock()
	retireAt := pool.retireAt
	pool.mu.Unlock()
	want := ownerLeaf.Leaf.NotAfter
	if routerLeaf.Leaf.NotAfter.Before(want) {
		want = routerLeaf.Leaf.NotAfter
	}
	if !retireAt.Equal(want) {
		t.Fatalf("pool retires at %v, want %v, the first leaf expiry", retireAt, want)
	}
}

// newTestMeshCA is a mesh CA for leaves namedLeaf issues.
func newTestMeshCA(t *testing.T) *issuer.CA {
	t.Helper()
	ca, err := issuer.NewCA("mesh", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}
