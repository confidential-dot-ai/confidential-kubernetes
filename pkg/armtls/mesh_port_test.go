package armtls

import (
	"context"
	"crypto/tls"
	"net"
	"slices"
	"testing"
	"time"
)

func TestMeshPortALPN(t *testing.T) {
	tests := []struct {
		port uint16
		want string
	}{
		{port: 1, want: "c8s-mesh/1:1"},
		{port: 4096, want: "c8s-mesh/1:4096"},
		{port: 65535, want: "c8s-mesh/1:65535"},
	}
	for _, tc := range tests {
		if got := MeshPortALPN(tc.port); got != tc.want {
			t.Errorf("MeshPortALPN(%d) = %q, want %q", tc.port, got, tc.want)
		}
	}
}

// meshPortConfigs are a mesh server's base configuration and a mesh client's
// that requires requirePort, 0 for none, under one mesh CA.
func meshPortConfigs(t *testing.T, requirePort uint16) (server, client *tls.Config) {
	t.Helper()
	caKey, caCert := generateCACert(t)
	server, _, err := NewMeshServerTLSConfig(&MeshConfig{
		CertProvider: &mockProvider{cert: signMeshLeaf(t, caKey, caCert, meshLeafSpec{}), ttl: time.Hour},
		MeshCA:       caCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	client, _, err = NewMeshClientTLSConfig(&MeshConfig{
		CertProvider: &mockProvider{cert: signMeshLeaf(t, caKey, caCert, meshLeafSpec{}), ttl: time.Hour},
		MeshCA:       caCert,
		RequirePort:  requirePort,
	})
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

// handshakeResult is one handshake as each side saw it.
type handshakeResult struct {
	protocol             string
	serverErr, clientErr error
}

// serverHandshake runs one handshake and collects the server's own error,
// which a TLS 1.3 client does not wait for.
func serverHandshake(t *testing.T, server, client *tls.Config) handshakeResult {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	served := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			served <- err
			return
		}
		defer conn.Close()
		served <- tls.Server(conn, server).HandshakeContext(context.Background())
	}()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), client)
	if err != nil {
		return handshakeResult{serverErr: <-served, clientErr: err}
	}
	defer conn.Close()
	return handshakeResult{protocol: conn.ConnectionState().NegotiatedProtocol, serverErr: <-served}
}

func TestMeshPortHandshake(t *testing.T) {
	noALPN := func(c *tls.Config) {
		c.NextProtos = nil
		c.VerifyConnection = nil
	}
	tests := []struct {
		name          string
		serverPort    uint16 // 0 serves the base configuration
		requirePort   uint16
		editServer    func(*tls.Config)
		editClient    func(*tls.Config)
		want          string // empty when the handshake must fail
		clientRefuses bool   // the client, not the server, must refuse
	}{
		{name: "port client, server for that port", serverPort: 4096, requirePort: 4096, want: MeshPortALPN(4096)},
		{name: "port client, server for another port", serverPort: 9090, requirePort: 4096},
		{name: "port client, plain server", requirePort: 4096},
		{name: "port client, server selecting no ALPN", requirePort: 4096, editServer: noALPN, clientRefuses: true},
		{name: "plain client, port server", serverPort: 4096, want: MeshALPN},
		{name: "client offering no ALPN, port server", serverPort: 4096, editClient: noALPN},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server, client := meshPortConfigs(t, tc.requirePort)
			if tc.serverPort != 0 {
				var err error
				if server, err = MeshServerConfigForPort(server, tc.serverPort); err != nil {
					t.Fatal(err)
				}
			}
			if tc.editServer != nil {
				tc.editServer(server)
			}
			if tc.editClient != nil {
				tc.editClient(client)
			}
			got := serverHandshake(t, server, client)
			if tc.clientRefuses {
				if got.clientErr == nil {
					t.Errorf("client handshake = nil, want a refusal (negotiated %q)", got.protocol)
				}
				return
			}
			if tc.want == "" {
				if got.serverErr == nil {
					t.Errorf("server handshake = nil, want a refusal (client negotiated %q, %v)", got.protocol, got.clientErr)
				}
				return
			}
			if got.serverErr != nil || got.clientErr != nil || got.protocol != tc.want {
				t.Errorf("handshake = %q, server %v, client %v; want %q", got.protocol, got.serverErr, got.clientErr, tc.want)
			}
		})
	}
}

func TestMeshServerConfigForPort(t *testing.T) {
	base, _ := meshPortConfigs(t, 0)
	if _, err := MeshServerConfigForPort(base, 0); err == nil {
		t.Error("MeshServerConfigForPort(base, 0) = nil error, want a refusal")
	}
	if _, err := MeshServerConfigForPort(nil, 4096); err == nil {
		t.Error("MeshServerConfigForPort(nil, 4096) = nil error, want a refusal")
	}
	cfg, err := MeshServerConfigForPort(base, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{MeshPortALPN(4096), MeshALPN}; !slices.Equal(cfg.NextProtos, want) {
		t.Errorf("MeshServerConfigForPort(base, 4096).NextProtos = %q, want %q", cfg.NextProtos, want)
	}
	if want := []string{MeshALPN}; !slices.Equal(base.NextProtos, want) {
		t.Errorf("base NextProtos after MeshServerConfigForPort = %q, want %q", base.NextProtos, want)
	}
}

func TestMeshServerRefusesRequirePort(t *testing.T) {
	caKey, caCert := generateCACert(t)
	_, _, err := NewMeshServerTLSConfig(&MeshConfig{
		CertProvider: &mockProvider{cert: signMeshLeaf(t, caKey, caCert, meshLeafSpec{}), ttl: time.Hour},
		MeshCA:       caCert,
		RequirePort:  4096,
	})
	if err == nil {
		t.Error("NewMeshServerTLSConfig(RequirePort: 4096) = nil error, want a refusal")
	}
}

func TestRequireNegotiatedNamesTheAcceptedProtocols(t *testing.T) {
	tests := []struct {
		name     string
		accepted []string
		want     string
	}{
		{"one protocol", []string{MeshALPN}, `armtls: peer negotiated protocol "", want "c8s-mesh/1"`},
		{"port form and plain", []string{MeshPortALPN(4096), MeshALPN}, `armtls: peer negotiated protocol "", want ["c8s-mesh/1:4096" "c8s-mesh/1"]`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := requireNegotiated(tc.accepted)(tls.ConnectionState{})
			if err == nil || err.Error() != tc.want {
				t.Errorf("requireNegotiated(%q)(no protocol) = %v, want %q", tc.accepted, err, tc.want)
			}
		})
	}
}
