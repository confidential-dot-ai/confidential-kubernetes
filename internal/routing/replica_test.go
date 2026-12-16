package routing

import (
	"context"
	"crypto/tls"
	"net/http"
	"testing"
)

// TestReplicaDialerAcceptsTheRouterWorkload: a replica is any mesh member
// naming the router's own workload, whatever allowlist stamped it; an
// unstamped router accepts any mesh member.
func TestReplicaDialerAcceptsTheRouterWorkload(t *testing.T) {
	tests := []struct {
		name       string
		routerLeaf func(f *fixture) tls.Certificate
		peerLeaf   func(f *fixture) tls.Certificate
		wantDial   bool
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
			name:       "another workload",
			routerLeaf: func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "router") },
			peerLeaf:   func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "other") },
		},
		{
			name:       "unstamped peer",
			routerLeaf: func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "router") },
			peerLeaf:   func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "") },
		},
		{
			name:       "unstamped router, any member",
			routerLeaf: func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "") },
			peerLeaf:   func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "other") },
			wantDial:   true,
		},
		{
			name:       "not a mesh member",
			routerLeaf: func(f *fixture) tls.Certificate { return issueLeaf(t, f.mesh, "") },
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
		})
	}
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
