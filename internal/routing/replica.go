package routing

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// ErrNotReplica marks a dial refused because the peer's leaf does not name the
// workload this router's leaf names, or this router's names none.
var ErrNotReplica = errors.New("routing: peer is not a replica of this router")

// ReplicaDialer returns a dial function that reaches another replica of this
// router as a mesh client, as a workload backend is reached. It accepts only a
// peer whose leaf names the same workload as this router's leaf, and does not
// dial while this router's leaf names none. The peer's allowlist digest is not
// compared: replicas may be stamped under different allowlists while a write
// rolls out, and a relay carries sealed bytes only. The connection it returns
// is a [ReplicaConn].
func ReplicaDialer(identity CredentialSource) func(ctx context.Context, network, addr string) (net.Conn, error) {
	// A replica that vanishes mid-request is noticed within a minute; one
	// that is slow is the owner's to bound.
	dialer := &net.Dialer{
		Timeout: dialTimeout,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     15 * time.Second,
			Interval: 15 * time.Second,
			Count:    3,
		},
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		config, own, err := replicaClientConfig(identity)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errRouterCredential, err)
		}
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		handshake, cancel := context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		mesh := tls.Client(conn, config)
		if err := mesh.HandshakeContext(handshake); err != nil {
			conn.Close()
			return nil, err
		}
		notAfter := own.NotAfter
		if peer := mesh.ConnectionState().PeerCertificates[0]; peer.NotAfter.Before(notAfter) {
			notAfter = peer.NotAfter
		}
		return &ReplicaConn{Conn: mesh, notAfter: notAfter}, nil
	}
}

// ReplicaConn is a mesh connection to another replica.
type ReplicaConn struct {
	*tls.Conn
	notAfter time.Time
}

// NotAfter is when the first of the two leaves its handshake authenticated
// expires. A pooled connection skips that handshake, so it must not carry a
// new request from then on.
func (c *ReplicaConn) NotAfter() time.Time { return c.notAfter }

// replicaClientConfig returns the mesh client configuration and the router
// leaf it presents.
func replicaClientConfig(identity CredentialSource) (*tls.Config, *x509.Certificate, error) {
	cred, err := identity()
	if err != nil {
		return nil, nil, err
	}
	if len(cred.MeshCAs) != 1 {
		return nil, nil, fmt.Errorf("mesh CA bundle holds %d certificates, want one", len(cred.MeshCAs))
	}
	leaf, err := parsedLeaf(cred.Certificate)
	if err != nil {
		return nil, nil, err
	}
	workload, err := routerWorkload(leaf)
	if err != nil {
		return nil, nil, err
	}
	config, _, err := armtls.NewMeshClientTLSConfig(&armtls.MeshConfig{
		CertProvider: routerLeaf{cert: cred.Certificate},
		MeshCA:       cred.MeshCAs[0],
		AcceptPeer:   acceptReplica(workload),
	})
	return config, leaf, err
}

func parsedLeaf(cert *tls.Certificate) (*x509.Certificate, error) {
	if cert.Leaf != nil {
		return cert.Leaf, nil
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse router leaf: %w", err)
	}
	return leaf, nil
}

// routerWorkload returns the workload name stamped on the router's leaf, which
// a replica's leaf must also name.
func routerWorkload(leaf *x509.Certificate) (string, error) {
	stamp, err := armtls.MatchedWorkloadFromCert(leaf)
	if err != nil {
		return "", fmt.Errorf("router stamp: %w", err)
	}
	if stamp == nil {
		return "", fmt.Errorf("%w: router leaf names no workload to recognise a replica by", ErrNotReplica)
	}
	return stamp.Name, nil
}

// acceptReplica admits only a peer whose leaf names workload.
func acceptReplica(workload string) func(armtls.Peer) error {
	return func(peer armtls.Peer) error {
		if peer.WorkloadName == workload {
			return nil
		}
		return fmt.Errorf("%w: its leaf names workload %q, and this router is %q", ErrNotReplica, peer.WorkloadName, workload)
	}
}
