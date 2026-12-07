package acme

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

// freePort reserves a loopback port and releases it for the listener under
// test.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestRunIssuesAndInstalls drives the real run(): bootstrap placeholder, the
// challenge listener, ACME issuance against the fake directory for the domains
// and the published route host, the installed key's mode, and shutdown when
// its context is cancelled. nginx reads it per TLS handshake.
func TestRunIssuesAndInstalls(t *testing.T) {
	ca := newTestCA(t)
	port := freePort(t)
	fake := newFakeACME(t, ca, "http://127.0.0.1:"+strconv.Itoa(port))

	// Stub nginx :80 server: proxies to the challenge listener run() starts,
	// so the front-door probe exercises the production topology.
	frontDoor := httptest.NewServer(httputil.NewSingleHostReverseProxy(&url.URL{
		Scheme: "http",
		Host:   "127.0.0.1:" + strconv.Itoa(port),
	}))
	t.Cleanup(frontDoor.Close)

	publication := newRoutePublication(t)
	publication.apply(t, "route.example")

	readyPort := freePort(t)
	credentials := t.TempDir()
	certDir := filepath.Join(credentials, "tls")
	keyDir := filepath.Join(credentials, "key")
	cfg := config{
		domains:       []string{"lb.example.com", "infer.lb.example.com"},
		directoryURL:  fake.directoryURL(),
		email:         "ops@example.com",
		challengePort: port,
		httpPort:      serverPort(t, frontDoor.URL),
		readyPort:     readyPort,
		certDir:       certDir,
		keyDir:        keyDir,
		logLevel:      "debug",

		routePublicationPort: publication.port,
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runWith(ctx, cfg, testPublicProbeClient(t, frontDoor.URL)) }()

	// The install lands a CA-issued (non-self-issued) leaf.
	deadline := time.Now().Add(30 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("no CA-issued certificate covering the route host installed")
		}
		data, err := os.ReadFile(filepath.Join(certDir, certFile))
		if err == nil {
			leaf, err := certutil.ParseCertificatePEM(data)
			if err == nil && leaf.Issuer.CommonName == "Fake ACME CA" && slices.Contains(leaf.DNSNames, "route.example") {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	info, err := os.Stat(filepath.Join(keyDir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	// Group-readable: nginx serves this key as another identity, and the
	// pod's fsGroup owns the directory.
	if info.Mode().Perm() != keyMode {
		t.Fatalf("key mode = %v, want %v", info.Mode().Perm(), os.FileMode(keyMode))
	}
	// The issued leaf makes the pod Ready.
	resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(readyPort) + "/servingz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /servingz with the issued leaf = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop when its context was cancelled")
	}
}

func TestRunValidatesConfig(t *testing.T) {
	cfg := validTestConfig()
	cfg.logLevel = "info"
	cfg.domains = []string{"-bad-"}
	if err := run(t.Context(), cfg); err == nil {
		t.Fatal("run accepted an invalid domain")
	}
}

// The pod is not Ready while the front door serves the bootstrap placeholder:
// with no issuance, /readyz lets nginx start but /servingz stays 503.
func TestRunServingzWaitsForIssuance(t *testing.T) {
	port := freePort(t)
	readyPort := freePort(t)
	frontDoor := httptest.NewServer(httputil.NewSingleHostReverseProxy(&url.URL{
		Scheme: "http",
		Host:   "127.0.0.1:" + strconv.Itoa(port),
	}))
	t.Cleanup(frontDoor.Close)
	directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	t.Cleanup(directory.Close)

	credentials := t.TempDir()
	cfg := config{
		domains:       []string{"lb.example.com"},
		directoryURL:  directory.URL,
		challengePort: port,
		httpPort:      serverPort(t, frontDoor.URL),
		readyPort:     readyPort,
		certDir:       filepath.Join(credentials, "tls"),
		keyDir:        filepath.Join(credentials, "key"),
		logLevel:      "debug",
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runWith(ctx, cfg, testPublicProbeClient(t, frontDoor.URL)) }()

	status := func(path string) int {
		resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(readyPort) + path)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	deadline := time.Now().Add(10 * time.Second)
	for status("/readyz") != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("/readyz never reported the placeholder written")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := status("/servingz"); got != http.StatusServiceUnavailable {
		t.Fatalf("GET /servingz with the placeholder = %d, want %d", got, http.StatusServiceUnavailable)
	}

	stop()
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
}
