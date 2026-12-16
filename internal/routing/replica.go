package routing

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// ReplicaDialer returns a dial function that reaches another replica of this
// router as a mesh client, as a workload backend is reached. It accepts any
// mesh member when this router's leaf names no workload, and otherwise only a
// peer whose leaf names the same one. The peer's allowlist digest is not
// compared: replicas may be stamped under different allowlists while a write
// rolls out, and a relay carries sealed bytes only.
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
		config, err := replicaClientConfig(identity)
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
	cred, err := identity()
	if err != nil {
		return nil, err
	}
	if len(cred.MeshCAs) != 1 {
		return nil, fmt.Errorf("mesh CA bundle holds %d certificates, want one", len(cred.MeshCAs))
	}
	leaf := cred.Certificate.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(cred.Certificate.Certificate[0]); err != nil {
			return nil, fmt.Errorf("parse router leaf: %w", err)
		}
	}
	stamp, err := armtls.MatchedWorkloadFromCert(leaf)
	if err != nil {
		return nil, fmt.Errorf("router stamp: %w", err)
	}
	config, _, err := armtls.NewMeshClientTLSConfig(&armtls.MeshConfig{
		CertProvider: routerLeaf{cert: cred.Certificate},
		MeshCA:       cred.MeshCAs[0],
		AcceptPeer:   acceptReplica(stamp),
	})
	return config, err
}

// acceptReplica admits a peer naming the workload stamp names, and any mesh
// member when stamp is nil.
func acceptReplica(stamp *armtls.MatchedWorkload) func(armtls.Peer) error {
	return func(peer armtls.Peer) error {
		if stamp == nil || peer.WorkloadName == stamp.Name {
			return nil
		}
		return fmt.Errorf("routing: replica leaf names workload %q, and this router is %q", peer.WorkloadName, stamp.Name)
	}
}
