package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

// testCert mints a throwaway self-signed TLS certificate for listener and dial tests.
func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	cert, err := selfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// writeTestPEM writes cert's chain and EC private key to temp files for --cert/--key tests.
func writeTestPEM(t *testing.T, cert tls.Certificate) (string, string) {
	t.Helper()
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, certutil.EncodeCertPEM(der)...)
	}
	key, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("unexpected private key type %T", cert.PrivateKey)
	}
	keyPEM, err := certutil.MarshalECKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, chain, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// serve runs a TLS 1.3 listener requiring the mesh ALPN and a client certificate.
func serve(t *testing.T, verify func([][]byte, [][]*x509.Certificate) error, handle func(net.Conn)) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:            tls.VersionTLS13,
		Certificates:          []tls.Certificate{testCert(t)},
		ClientAuth:            tls.RequireAnyClientCert,
		NextProtos:            []string{armtls.MeshALPN},
		VerifyPeerCertificate: verify,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != armtls.MeshALPN {
				return errors.New("missing mesh ALPN")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if err := conn.(*tls.Conn).Handshake(); err != nil {
					return
				}
				handle(conn)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestDialRejectedCertificate(t *testing.T) {
	addr := serve(t,
		func([][]byte, [][]*x509.Certificate) error { return errors.New("armtls: peer attestation failed") },
		func(net.Conn) { t.Error("handler ran after a rejected certificate") })

	r := dial(context.Background(), addr, testCert(t), 5*time.Second)
	if !r.TLS || r.Bytes != 0 || r.Status != 0 || r.Body != "" {
		t.Fatalf("report = %+v, want tls true and nothing received", r)
	}
	if !strings.Contains(r.Error, "bad certificate") {
		t.Fatalf("error = %q, want the server's bad certificate alert", r.Error)
	}
	t.Logf("rejected certificate reports error %q", r.Error)
}

func TestDialAccepted(t *testing.T) {
	addr := serve(t, nil, func(conn net.Conn) {
		br := bufio.NewReader(conn)
		request, err := br.ReadString('\n')
		if err != nil || request != "GET / HTTP/1.0\r\n" {
			t.Errorf("first line = %q, %v; want HTTP request line", request, err)
			return
		}
		host, err := br.ReadString('\n')
		wantHost := "Host: " + conn.LocalAddr().String() + "\r\n"
		if err != nil || host != wantHost {
			t.Errorf("host header = %q, %v; want %q", host, err, wantHost)
			return
		}
		conn.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello"))
	})

	r := dial(context.Background(), addr, testCert(t), 5*time.Second)
	if !r.TLS || r.Error != "" || r.Status != 200 || r.Body != "hello" || r.Bytes == 0 {
		t.Fatalf("report = %+v", r)
	}
}

func TestDialClosedWithoutBytes(t *testing.T) {
	addr := serve(t, nil, func(net.Conn) {})
	r := dial(context.Background(), addr, testCert(t), 5*time.Second)
	if !r.TLS || r.Bytes != 0 || r.Error != "EOF" {
		t.Fatalf("report = %+v, want tls true and EOF before any byte", r)
	}
}

func TestDialNonHTTPReply(t *testing.T) {
	addr := serve(t, nil, func(conn net.Conn) {
		bufio.NewReader(conn).ReadString('\n')
		conn.Write(bytes.Repeat([]byte("x"), 2*maxBody))
	})
	r := dial(context.Background(), addr, testCert(t), 5*time.Second)
	if r.Status != 0 || r.Bytes != 2*maxBody || len(r.Body) != maxBody {
		t.Fatalf("report = %+v (body %d bytes)", r, len(r.Body))
	}
}

func TestDialRejectsServerWithoutMeshALPN(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{testCert(t)},
		ClientAuth:   tls.RequireAnyClientCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		ln.Close()
		<-done
	})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if err := conn.(*tls.Conn).Handshake(); err != nil {
			return
		}
		buf := make([]byte, 1)
		if n, _ := conn.Read(buf); n > 0 {
			t.Errorf("server received %d application bytes despite missing mesh ALPN", n)
		}
	}()

	r := dial(context.Background(), ln.Addr().String(), testCert(t), 5*time.Second)
	if r.TLS || r.Bytes != 0 || !strings.Contains(r.Error, armtls.MeshALPN) {
		t.Fatalf("report = %+v, want handshake failure naming %q", r, armtls.MeshALPN)
	}
}

func TestDialUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	r := dial(context.Background(), addr, testCert(t), time.Second)
	if r.TLS || r.Bytes != 0 || r.Error == "" {
		t.Fatalf("report = %+v", r)
	}
}

func TestRunUsage(t *testing.T) {
	for _, args := range [][]string{
		{"127.0.0.1:1"},
		{"--self-signed"},
		{"--self-signed", "127.0.0.1:1", "10.0.0.2:80"},
		{"--mesh", "--self-signed", "127.0.0.1:1", "10.0.0.2:80"},
		{"--mesh=false", "--self-signed", "127.0.0.1:1"},
		{"--self-signed", "--timeout", "0s", "127.0.0.1:1"},
		{"--self-signed", "--timeout", "-1s", "127.0.0.1:1"},
		{"--self-signed", "--cert", "a", "--key", "b", "127.0.0.1:1"},
		{"--cert", "a", "127.0.0.1:1"},
		{"--key", "b", "127.0.0.1:1"},
		{"--foreign-ca", "--self-signed", "127.0.0.1:1"},
		{"--foreign-ca", "--cert", "x", "--key", "y", "127.0.0.1:1"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != exitUsage || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q; want usage error", args, code, stdout.String(), stderr.String())
		}
	}
}

// TestRunReport drives the CLI end to end against a rejecting server with a
// certificate from files, and checks the report is the only stdout line.
func TestRunReport(t *testing.T) {
	addr := serve(t,
		func([][]byte, [][]*x509.Certificate) error { return errors.New("no") },
		func(net.Conn) {})
	certFile, keyFile := writeTestPEM(t, testCert(t))

	var stdout, stderr bytes.Buffer
	code := run([]string{"--mesh", "--cert", certFile, "--key", keyFile, addr}, &stdout, &stderr)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("run = %d, stderr %q", code, stderr.String())
	}
	var r report
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil || strings.Count(stdout.String(), "\n") != 1 {
		t.Fatalf("stdout %q is not one JSON line: %v", stdout.String(), err)
	}
	if !r.TLS || r.Bytes != 0 || !strings.Contains(r.Error, "bad certificate") {
		t.Fatalf("report = %+v", r)
	}
}

func TestRunMeshSources(t *testing.T) {
	fixture := testCert(t)
	certFile, keyFile := writeTestPEM(t, fixture)
	for _, tc := range []struct {
		name      string
		args      []string
		wantChain int
		wantLeaf  []byte
	}{
		{name: "cert-and-key-with-mesh", args: []string{"--mesh", "--cert", certFile, "--key", keyFile}, wantChain: 1, wantLeaf: fixture.Certificate[0]},
		{name: "cert-and-key-default-mesh", args: []string{"--cert", certFile, "--key", keyFile}, wantChain: 1, wantLeaf: fixture.Certificate[0]},
		{name: "foreign-ca", args: []string{"--mesh", "--foreign-ca"}, wantChain: 2},
		{name: "self-signed", args: []string{"--mesh", "--self-signed"}, wantChain: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotCerts := make(chan [][]byte, 1)
			addr := serve(t,
				func(raw [][]byte, _ [][]*x509.Certificate) error {
					copied := make([][]byte, len(raw))
					for i, der := range raw {
						copied[i] = append([]byte(nil), der...)
					}
					gotCerts <- copied
					return nil
				},
				func(conn net.Conn) {
					bufio.NewReader(conn).ReadString('\n')
					conn.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello"))
				})
			var stdout, stderr bytes.Buffer
			if code := run(append(tc.args, addr), &stdout, &stderr); code != 0 || stderr.Len() != 0 {
				t.Fatalf("run = %d, stderr %q", code, stderr.String())
			}
			var r report
			if err := json.Unmarshal(stdout.Bytes(), &r); err != nil || r.Status != 200 || r.Body != "hello" {
				t.Fatalf("report %q: %v", stdout.String(), err)
			}
			chain := <-gotCerts
			if len(chain) != tc.wantChain {
				t.Fatalf("presented chain length = %d, want %d", len(chain), tc.wantChain)
			}
			if tc.wantLeaf != nil && !bytes.Equal(chain[0], tc.wantLeaf) {
				t.Fatal("presented leaf does not match supplied PEM certificate")
			}
		})
	}
}
