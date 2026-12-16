//go:build linux

package armtlsmesh

import (
	"crypto/tls"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// portClient is a mesh client under ca that requires the server to deliver
// to port, 0 for a plain mesh client.
func (ca meshCA) portClient(t *testing.T, port uint16) *tls.Config {
	t.Helper()
	set := ca.issue(t, leafSpec{})
	cert, err := tls.X509KeyPair(set.ChainPEM, set.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := newPublishedCredentials(&cert)
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := armtls.NewMeshClientTLSConfig(&armtls.MeshConfig{
		CertProvider: provider,
		MeshCA:       ca.cert,
		RequirePort:  port,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// The inbound handshake proves the captured destination's port: a client
// requiring that port is delivered, one requiring another is refused before
// the application is dialled, and a plain mesh client is delivered as before.
func TestInboundProvesTheCapturedPort(t *testing.T) {
	ca := newMeshCA(t, time.Hour)
	volume := testVolume(t)
	publishSet(t, volume, ca.issue(t, leafSpec{}))
	app := startEchoServer(t, nil)
	_, listeners := startTestEndpoint(t, volume, testPodAddress, app.addr())
	captured := netip.MustParseAddrPort(app.addr()).Port()

	tests := []struct {
		name        string
		requirePort uint16
		want        string // the negotiated protocol, empty when refused
	}{
		{name: "client requiring the captured port", requirePort: captured, want: armtls.MeshPortALPN(captured)},
		{name: "client requiring another port", requirePort: captured - 1},
		{name: "plain mesh client", want: armtls.MeshALPN},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := app.delivered.Load()
			client := ca.portClient(t, tc.requirePort)
			if tc.want == "" {
				dialMeshPeer(t, listeners.inbound.Addr().String(), client)
				if got := app.delivered.Load() - before; got != 0 {
					t.Errorf("handleInbound(require port %d, captured %d) dialled the application %d times, want 0", tc.requirePort, captured, got)
				}
				return
			}
			conn, err := tls.Dial("tcp", listeners.inbound.Addr().String(), client)
			if err != nil {
				t.Fatalf("handshake requiring port %d: %v", tc.requirePort, err)
			}
			defer conn.Close()
			if got := roundTrip(t, conn, "ping"); got != "ping" {
				t.Errorf("relayed %q, want %q", got, "ping")
			}
			if got := conn.ConnectionState().NegotiatedProtocol; got != tc.want {
				t.Errorf("negotiated %q, want %q", got, tc.want)
			}
		})
	}
}

// One endpoint's outbound side reaches another's inbound side, which offers
// the port protocol, under the plain mesh protocol.
func TestOutboundReachesAPortProvingInbound(t *testing.T) {
	ca := newMeshCA(t, time.Hour)
	serverVolume, clientVolume := testVolume(t), testVolume(t)
	publishSet(t, serverVolume, ca.issue(t, leafSpec{}))
	publishSet(t, clientVolume, ca.issue(t, leafSpec{}))
	app := startEchoServer(t, nil)
	_, server := startTestEndpoint(t, serverVolume, testPodAddress, app.addr())
	_, client := startTestEndpoint(t, clientVolume, testPeerAddress, server.inbound.Addr().String())

	conn, err := net.Dial("tcp", client.outbound.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := roundTrip(t, conn, "ping"); got != "ping" {
		t.Errorf("carried %q, want %q", got, "ping")
	}
}

// A connection captured for port 0 names no port the endpoint can prove, so
// it gets no handshake.
func TestInboundRefusesACapturedPortZero(t *testing.T) {
	ca := newMeshCA(t, time.Hour)
	volume := testVolume(t)
	publishSet(t, volume, ca.issue(t, leafSpec{}))
	_, listeners := startTestEndpoint(t, volume, testPodAddress, "127.0.0.1:0")

	conn, err := tls.Dial("tcp", listeners.inbound.Addr().String(), ca.portClient(t, 0))
	if err == nil {
		conn.Close()
		t.Fatal("handleInbound(captured 127.0.0.1:0) completed a handshake, want a refusal")
	}
}
