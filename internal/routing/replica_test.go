package routing

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"testing"
	"time"
)

// TestReplicaDialerAcceptsTheRouterWorkload: a replica is a mesh member naming
// the router's own workload, whatever allowlist stamped it; an unstamped router
// accepts no peer.
func TestReplicaDialerAcceptsTheRouterWorkload(t *testing.T) {
	tests := []struct {
		name           string
		routerLeaf     func(f *fixture) tls.Certificate
		peerLeaf       func(f *fixture) tls.Certificate
		wantDial       bool
		wantNotReplica bool
	}{
		{
			name:       "same workload, same allowlist",
			routerLeaf: func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "router") },
			peerLeaf:   func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "router") },
			wantDial:   true,
		},
		{
			name:       "same workload, another allowlist",
			routerLeaf: func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "router") },
			peerLeaf:   func(f *fixture) tls.Certificate { return issueStampedLeaf(t, f.mesh, "router", digestOf(9)) },
			wantDial:   true,
		},
		{
			name:           "another workload",
			routerLeaf:     func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "router") },
			peerLeaf:       func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "other") },
			wantNotReplica: true,
		},
		{
			name:           "unstamped peer",
			routerLeaf:     func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "router") },
			peerLeaf:       func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "") },
			wantNotReplica: true,
		},
		{
			name:           "unstamped router, another workload",
			routerLeaf:     func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "") },
			peerLeaf:       func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "other") },
			wantNotReplica: true,
		},
		{
			name:           "unstamped router, unstamped peer",
			routerLeaf:     func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "") },
			peerLeaf:       func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "") },
			wantNotReplica: true,
		},
		{
			name:       "not a mesh member",
			routerLeaf: func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "router") },
			peerLeaf:   func(*fixture) tls.Certificate { return issueLeaf(t, newCA(t, "other mesh"), "router") },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.renew(t, tc.routerLeaf(f))
			peer := startBackend(t, "peer", tc.peerLeaf(f))
			dial := ReplicaDialer(f.identity.Credential)

			conn, err := dial(context.Background(), "tcp", peer.addr())
			if err == nil {
				conn.Close()
			}
			if got := err == nil; got != tc.wantDial {
				t.Fatalf("ReplicaDialer()(%s) = %v, want dialled %v", peer.addr(), err, tc.wantDial)
			}
			if got := errors.Is(err, ErrNotReplica); got != tc.wantNotReplica {
				t.Fatalf("ReplicaDialer()(%s) = %v, want ErrNotReplica %v", peer.addr(), err, tc.wantNotReplica)
			}
		})
	}
}

// TestReplicaDialerSendsNothingFromAnUnstampedRouter: a mesh member at a
// replica's address gets no request from a router whose leaf names no workload.
func TestReplicaDialerSendsNothingFromAnUnstampedRouter(t *testing.T) {
	f := newFixture(t)
	f.renew(t, issueLeaf(t, f.mesh, ""))
	peer := startBackend(t, "peer", issueLeaf(t, f.mesh, "router"))
	client := &http.Client{Transport: &http.Transport{DialContext: ReplicaDialer(f.identity.Credential)}}

	resp, err := client.Get("http://" + peer.addr() + "/")
	if err == nil {
		resp.Body.Close()
		t.Fatalf("GET through an unstamped router = %s, want a refused dial", resp.Status)
	}
	if !errors.Is(err, ErrNotReplica) {
		t.Fatalf("GET through an unstamped router = %v, want ErrNotReplica", err)
	}
	if hits := peer.hits.Load(); hits != 0 {
		t.Fatalf("peer served %d requests, want 0", hits)
	}
}

// TestReplicaDialerParsesTheRouterLeaf: a router credential whose leaf is not
// yet parsed still names the router's workload.
func TestReplicaDialerParsesTheRouterLeaf(t *testing.T) {
	f := newFixture(t)
	peer := startBackend(t, "peer", issueLeaf(t, f.mesh, "router"))
	unparsed := func() (MeshCredential, error) {
		cred, err := f.identity.Credential()
		if err != nil {
			return MeshCredential{}, err
		}
		cert := *cred.Certificate
		cert.Leaf = nil
		cred.Certificate = &cert
		return cred, nil
	}

	conn, err := ReplicaDialer(unparsed)(context.Background(), "tcp", peer.addr())
	if err != nil {
		t.Fatalf("ReplicaDialer()(%s) with an unparsed router leaf = %v, want a dial", peer.addr(), err)
	}
	conn.Close()
}

// TestReplicaConnExpiresWithTheFirstLeaf: a replica connection carries no
// request past the expiry of either leaf its handshake authenticated.
func TestReplicaConnExpiresWithTheFirstLeaf(t *testing.T) {
	f := newFixture(t)
	routerLeaf := issueLeaf(t, f.mesh, "router")
	f.renew(t, routerLeaf)
	peerLeaf := issueLeaf(t, f.mesh, "router")
	peer := startBackend(t, "peer", peerLeaf)

	conn, err := ReplicaDialer(f.identity.Credential)(context.Background(), "tcp", peer.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	replica, ok := conn.(*ReplicaConn)
	if !ok {
		t.Fatalf("ReplicaDialer() returned %T, want *ReplicaConn", conn)
	}
	want := notAfter(t, routerLeaf)
	if peerExpiry := notAfter(t, peerLeaf); peerExpiry.Before(want) {
		want = peerExpiry
	}
	if got := replica.NotAfter(); !got.Equal(want) {
		t.Fatalf("NotAfter() = %v, want %v", got, want)
	}
}

func notAfter(t *testing.T, cert tls.Certificate) time.Time {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.NotAfter
}

// TestReplicaDialerCarriesHTTP: an http.Transport speaks plain HTTP inside the
// mesh connection the dialer returns.
func TestReplicaDialerCarriesHTTP(t *testing.T) {
	f := newFixture(t)
	peer := startBackend(t, "peer", issueLeaf(t, f.mesh, "router"))
	client := &http.Client{Transport: &http.Transport{DialContext: ReplicaDialer(f.identity.Credential)}}

	resp, err := client.Get("http://" + peer.addr() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Backend"); got != "peer" {
		t.Fatalf("X-Backend = %q, want peer", got)
	}
}
