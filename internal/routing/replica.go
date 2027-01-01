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
// rolls out, and a relay carries sealed bytes only.
func ReplicaDialer(identity CredentialSource) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return meshDialer(func() (*tls.Config, error) { return replicaClientConfig(identity) })
}

// MemberDialer is ReplicaDialer accepting any mesh member. Its peer may run
// another release of the router, or be no router at all, so it is only for
// what that peer may see and answer.
func MemberDialer(identity CredentialSource) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return meshDialer(func() (*tls.Config, error) { return memberClientConfig(identity, nil) })
}

func meshDialer(clientConfig func() (*tls.Config, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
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
		config, err := clientConfig()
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
		return mesh, nil
	}
}

func replicaClientConfig(identity CredentialSource) (*tls.Config, error) {
	return memberClientConfig(identity, func(cert *tls.Certificate) (func(armtls.Peer) error, error) {
		workload, err := routerWorkload(cert)
		if err != nil {
			return nil, err
		}
		return acceptReplica(workload), nil
	})
}

// memberClientConfig is a mesh client's under identity. acceptFor, when set,
// makes the check of the peer from this router's own certificate.
func memberClientConfig(identity CredentialSource, acceptFor func(*tls.Certificate) (func(armtls.Peer) error, error)) (*tls.Config, error) {
	cred, err := identity()
	if err != nil {
		return nil, err
	}
	if len(cred.MeshCAs) != 1 {
		return nil, fmt.Errorf("mesh CA bundle holds %d certificates, want one", len(cred.MeshCAs))
	}
	var accept func(armtls.Peer) error
	if acceptFor != nil {
		if accept, err = acceptFor(cred.Certificate); err != nil {
			return nil, err
		}
	}
	config, _, err := armtls.NewMeshClientTLSConfig(&armtls.MeshConfig{
		CertProvider: routerLeaf{cert: cred.Certificate},
		MeshCA:       cred.MeshCAs[0],
		AcceptPeer:   accept,
	})
	return config, err
}

// routerWorkload returns the workload name stamped on the router's leaf, which
// a replica's leaf must also name.
func routerWorkload(cert *tls.Certificate) (string, error) {
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return "", fmt.Errorf("parse router leaf: %w", err)
		}
	}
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
