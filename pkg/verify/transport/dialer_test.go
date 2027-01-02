package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

// publicAddr is in a documentation range, which the dial guard does not refuse.
const publicAddr = "192.0.2.1"

// fixedAddr makes the dial guard check addr in place of every dialed address.
func fixedAddr(addr string) func(netip.AddrPort) netip.Addr {
	return func(netip.AddrPort) netip.Addr { return netip.MustParseAddr(addr) }
}

// trustServers makes transport trust only the test servers' certificates.
func trustServers(transport *http.Transport, servers ...*httptest.Server) *http.Transport {
	transport.TLSClientConfig.RootCAs = x509.NewCertPool()
	for _, server := range servers {
		transport.TLSClientConfig.RootCAs.AddCert(server.Certificate())
	}
	return transport
}

func getBody(t *testing.T, transport http.RoundTripper, url string) ([]byte, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := newClient(transport).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func countingServer(hits *atomic.Int32) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
}

func TestIsPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		publicAddr:               true,
		"11.0.0.1":               true,
		"100.128.0.1":            true,
		"172.32.0.1":             true,
		"2001:db8::1":            true,
		"64:ff9b::808:808":       true,
		"0.0.0.0":                false,
		"10.200.1.2":             false,
		"100.64.0.1":             false,
		"127.0.0.1":              false,
		"169.254.169.254":        false,
		"172.16.0.1":             false,
		"192.168.1.1":            false,
		"224.0.0.1":              false,
		"240.0.0.1":              false,
		"255.255.255.255":        false,
		"::":                     false,
		"::1":                    false,
		"::ffff:0:a00:20f":       false,
		"::ffff:10.0.0.1":        false,
		"64:ff9b::a00:1":         false,
		"64:ff9b:1::808:808":     false,
		"2001::808:808":          false,
		"2002:a00:1::1":          false,
		"fd00::1":                false,
		"fe80::1%eth0":           false,
		"fec0::1":                false,
		"ff02::1":                false,
		"::ffff:169.254.169.254": false,
		"64:ff9b::7f00:1%eth0":   false,
	} {
		if got := isPublic(netip.MustParseAddr(addr)); got != want {
			t.Errorf("isPublic(%s) = %t, want %t", addr, got, want)
		}
	}
	if isPublic(netip.Addr{}) {
		t.Error("the zero address is public")
	}
}

func TestGuardedTransportChecksDialedAddress(t *testing.T) {
	var hits atomic.Int32
	server := countingServer(&hits)
	defer server.Close()
	for _, tc := range []struct {
		name        string
		addrToCheck func(netip.AddrPort) netip.Addr
		accepted    bool
	}{
		{name: "public", addrToCheck: fixedAddr(publicAddr), accepted: true},
		{name: "private", addrToCheck: fixedAddr("10.0.0.2")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			_, err := getBody(t, trustServers(guardedTransport(tc.addrToCheck), server), server.URL)
			if (err == nil) != tc.accepted || (hits.Load() == 1) != tc.accepted {
				t.Fatalf("err = %v with %d requests, want accepted = %t", err, hits.Load(), tc.accepted)
			}
		})
	}
}

func TestNewFetcherRefusesLoopback(t *testing.T) {
	var hits atomic.Int32
	server := countingServer(&hits)
	defer server.Close()
	transport, ok := NewFetcher().client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("NewFetcher does not use an *http.Transport")
	}
	if _, err := getBody(t, trustServers(transport, server), server.URL); err == nil {
		t.Fatal("request to a loopback server succeeded")
	}
	if hits.Load() != 0 {
		t.Fatalf("loopback server saw %d requests", hits.Load())
	}
}

func TestGuardedTransportRefusesTLS(t *testing.T) {
	var hits atomic.Int32
	untrusted := countingServer(&hits)
	defer untrusted.Close()
	tls12 := httptest.NewUnstartedServer(untrusted.Config.Handler)
	tls12.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	tls12.StartTLS()
	defer tls12.Close()
	for _, tc := range []struct {
		name      string
		server    *httptest.Server
		transport *http.Transport
	}{
		{
			name:      "untrusted certificate",
			server:    untrusted,
			transport: trustServers(guardedTransport(fixedAddr(publicAddr))),
		},
		{
			name:      "TLS 1.2 only",
			server:    tls12,
			transport: trustServers(guardedTransport(fixedAddr(publicAddr)), tls12),
		},
	} {
		if _, err := getBody(t, tc.transport, tc.server.URL); err == nil {
			t.Errorf("%s: request succeeded", tc.name)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("servers saw %d requests", hits.Load())
	}
}

func TestGuardedTransportReturnsBytesAsServed(t *testing.T) {
	var served bytes.Buffer
	zw := gzip.NewWriter(&served)
	zw.Write(bytes.Repeat([]byte("artifact"), 512))
	zw.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "" {
			t.Error("request offered compression")
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(served.Bytes())
	}))
	defer server.Close()
	body, err := getBody(t, trustServers(guardedTransport(fixedAddr(publicAddr)), server), server.URL)
	if err != nil || !bytes.Equal(body, served.Bytes()) {
		t.Fatalf("err = %v, want the served gzip bytes", err)
	}
}

func TestGuardedTransportCapsResponseHeaders(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Padding", strings.Repeat("a", maxResponseHeaderBytes))
	}))
	defer server.Close()
	if _, err := getBody(t, trustServers(guardedTransport(fixedAddr(publicAddr)), server), server.URL); err == nil {
		t.Fatal("a response with headers over the cap was accepted")
	}
}

func TestGuardedTransportDialsEveryRequest(t *testing.T) {
	var dials atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			dials.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	transport := trustServers(guardedTransport(fixedAddr(publicAddr)), server)
	for range 2 {
		if _, err := getBody(t, transport, server.URL); err != nil {
			t.Fatal(err)
		}
	}
	if dials.Load() != 2 {
		t.Fatalf("2 requests used %d connections", dials.Load())
	}
}

func TestGuardedTransportUsesNoProxy(t *testing.T) {
	if guardedTransport(netip.AddrPort.Addr).Proxy != nil {
		t.Fatal("transport consults a proxy")
	}
}

// redirectRecorder answers every request with a redirect and records whether its context had a deadline.
type redirectRecorder struct {
	requests    int
	hadDeadline bool
}

func (r *redirectRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.requests++
	_, r.hadDeadline = req.Context().Deadline()
	return &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": {"/next"}},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func TestClientReturnsRedirectsAndBoundsEachHop(t *testing.T) {
	recorder := &redirectRecorder{}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://a.example/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := newClient(recorder).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || recorder.requests != 1 {
		t.Errorf("status %d after %d requests, want the redirect after 1", resp.StatusCode, recorder.requests)
	}
	if !recorder.hadDeadline {
		t.Error("a hop without a caller deadline has no deadline")
	}
}
