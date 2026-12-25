package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

// routePublication stands in for ta-attest: 404 until a manifest is applied,
// then the applied manifest's envelope. Its /readyz answers 503 while
// unsettled.
type routePublication struct {
	unsettled atomic.Bool
	port      int
	envelope  atomic.Pointer[[]byte]
	reads     atomic.Int32
}

func newRoutePublication(t *testing.T) *routePublication {
	t.Helper()
	p := &routePublication{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+routes.PublicationPath, func(w http.ResponseWriter, r *http.Request) {
		p.reads.Add(1)
		envelope := p.envelope.Load()
		if envelope == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(*envelope)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if p.unsettled.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p.port = serverPort(t, srv.URL)
	return p
}

// awaitReads returns once the publication was read n more times.
func (p *routePublication) awaitReads(t *testing.T, n int32) {
	t.Helper()
	want := p.reads.Load() + n
	for deadline := time.Now().Add(30 * time.Second); p.reads.Load() < want; {
		if time.Now().After(deadline) {
			t.Fatalf("the publication was read %d times, want %d", p.reads.Load(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// newRouteFollower is a test manager that follows a new publication.
func newRouteFollower(t *testing.T) (*manager, *routePublication) {
	t.Helper()
	mgr := newTestManager(t, newTestCA(t), testDomains)
	publication := newRoutePublication(t)
	mgr.routePublicationPort = publication.port
	return mgr, publication
}

// apply publishes a manifest with one route for each host and one pattern.
func (p *routePublication) apply(t *testing.T, hosts ...string) {
	t.Helper()
	backend := map[string]any{"address": "backend.example:8443", "workload": "backend"}
	routed := map[string]any{}
	for _, host := range hosts {
		routed[host] = map[string]any{"routes": []any{map[string]any{"path": "/", "match": "prefix", "backend": backend}}}
	}
	manifest, err := json.Marshal(map[string]any{
		"schema":        routes.Schema,
		"revision":      1,
		"notBefore":     "2026-09-01T00:00:00Z",
		"maxAgeSeconds": 86400,
		"hosts":         routed,
		"patterns":      []any{map[string]any{"hostSuffix": "agents.example", "workload": "agent", "port": 8443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p.publish(t, manifest)
}

func (p *routePublication) publish(t *testing.T, manifest []byte) {
	t.Helper()
	envelope, err := json.Marshal(routes.Envelope{Manifest: manifest})
	if err != nil {
		t.Fatal(err)
	}
	p.envelope.Store(&envelope)
}

// The certificate names are the configured domains, then the hosts of the
// applied route manifest in name order, each once; a pattern adds none.
func TestCertificateNamesAreConfiguredDomainsThenRouteHosts(t *testing.T) {
	t.Parallel()
	mgr, publication := newRouteFollower(t)
	publication.apply(t, "b.example", testDomains[0], "a.example")

	mgr.followRouteManifest()

	want := slices.Concat(testDomains, []string{"a.example", "b.example"})
	if !slices.Equal(mgr.domains, want) {
		t.Fatalf("certificate names = %v, want %v", mgr.domains, want)
	}
}

// One certificate holds maxCertificateNames names: past that the configured
// domains stay and the last route hosts are left out.
func TestCertificateLeavesOutRouteHostsPastTheNameLimit(t *testing.T) {
	t.Parallel()
	mgr, publication := newRouteFollower(t)
	var hosts []string
	for i := range maxCertificateNames {
		hosts = append(hosts, fmt.Sprintf("a%03d.example", i))
	}
	publication.apply(t, hosts...)
	mgr.followRouteManifest()

	mgr.ensure(t.Context())

	leaf, err := mgr.diskLeaf()
	if err != nil {
		t.Fatal(err)
	}
	routeHostsThatFit := maxCertificateNames - len(testDomains)
	want := slices.Concat(testDomains, hosts[:routeHostsThatFit])
	if !sameDomainSet(leaf.DNSNames, want) {
		t.Fatalf("certificate covers %v, want %v", leaf.DNSNames, want)
	}
}

// Only a manifest that was read changes the names: a ta-attest that has
// applied none, serves something else or is down keeps them, so its restart
// orders nothing.
func TestUnreadRouteManifestKeepsCertificateNames(t *testing.T) {
	t.Parallel()
	mgr, publication := newRouteFollower(t)
	publication.apply(t, "route.example")
	mgr.followRouteManifest()
	followed := slices.Clone(mgr.domains)

	for _, unread := range []struct {
		name  string
		cause func()
	}{
		{"none applied", func() { publication.envelope.Store(nil) }},
		{"not a manifest", func() { publication.publish(t, []byte(`{"schema":"other"}`)) }},
		{"not listening", func() { mgr.routePublicationPort = freePort(t) }},
	} {
		unread.cause()
		mgr.followRouteManifest()
		if !slices.Equal(mgr.domains, followed) {
			t.Fatalf("%s: certificate names = %v, want the followed %v", unread.name, mgr.domains, followed)
		}
	}
}

// A host the manifest gains reaches the certificate while the sidecar runs, a
// manifest that stays the same orders nothing, and a host the manifest loses
// leaves the certificate.
func TestRunFollowsTheAppliedRouteManifest(t *testing.T) {
	t.Parallel()
	mgr, publication := newRouteFollower(t)
	mgr.recheck = time.Hour
	mgr.retry = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { mgr.run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	configured := []string{"infer.lb.example.com", "lb.example.com"}
	withRouteHost := []string{"infer.lb.example.com", "lb.example.com", "route.example"}

	awaitCertificateFor(t, mgr, configured)
	publication.apply(t, "route.example")
	awaitCertificateFor(t, mgr, withRouteHost)

	issued := readCertificate(t, mgr)
	publication.awaitReads(t, 3)
	if !bytes.Equal(readCertificate(t, mgr), issued) {
		t.Fatal("an unchanged route manifest ordered another certificate")
	}

	publication.apply(t)
	awaitCertificateFor(t, mgr, configured)
}

// The first order waits for the router's first route fetch, so the first
// certificate, which makes the pod Ready, covers the manifest's hosts.
func TestFirstOrderWaitsForTheRouteFetch(t *testing.T) {
	t.Parallel()
	mgr, publication := newRouteFollower(t)
	publication.unsettled.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { mgr.run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	time.Sleep(1500 * time.Millisecond)
	if mgr.servesIssued() {
		t.Fatal("a certificate was ordered before the route fetch settled")
	}
	publication.apply(t, "route.example")
	publication.unsettled.Store(false)
	awaitCovered(t, mgr)
	awaitCertificateFor(t, mgr, []string{"infer.lb.example.com", "lb.example.com", "route.example"})
	if got := publication.reads.Load(); got != 1 {
		t.Fatalf("the first certificate took %d reads of the manifest, want 1", got)
	}
}

// The launch hostnames get a certificate while the route fetch does not settle,
// but the pod takes over from another router only once the hosts of what it
// fetched are covered too. A manifest that changes later does not undo that.
func TestHandoverWaitsForTheRouteHosts(t *testing.T) {
	t.Parallel()
	for name, hosts := range map[string][]string{"a manifest": {"route.example"}, "no manifest": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mgr, publication := newRouteFollower(t)
			publication.unsettled.Store(true)
			mgr.retry = 10 * time.Millisecond
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { mgr.run(ctx); close(done) }()
			defer func() { cancel(); <-done }()

			configured := []string{"infer.lb.example.com", "lb.example.com"}
			awaitCertificateFor(t, mgr, configured)
			publication.awaitReads(t, 3)
			if mgr.covered.Load() {
				t.Fatal("covered before the route fetch settled")
			}
			if hosts != nil {
				publication.apply(t, hosts...)
			}
			publication.unsettled.Store(false)
			awaitCovered(t, mgr)
			leaf, err := mgr.diskLeaf()
			if err != nil {
				t.Fatal(err)
			}
			if want := slices.Concat(configured, hosts); !sameDomainSet(leaf.DNSNames, want) {
				t.Fatalf("covered with a certificate for %v, want %v", leaf.DNSNames, want)
			}
			publication.unsettled.Store(true)
			publication.awaitReads(t, 3)
			if !mgr.covered.Load() {
				t.Fatal("a later failed fetch took the router out")
			}
		})
	}
}

// A failed order covers nothing, and a name that reaches no router is left
// out of what is covered.
func TestCoversOnlyWhatWasIssued(t *testing.T) {
	t.Parallel()
	mgr := newTestManager(t, newTestCA(t), testDomains)
	mgr.probe = testPublicProbeClient(t, "http://127.0.0.1:1")
	mgr.ensure(t.Context())
	if mgr.covered.Load() {
		t.Error("covered although no name reaches the router")
	}
	mgr.probe = nil
	directory := mgr.directoryURL
	mgr.directoryURL = "http://127.0.0.1:1"
	mgr.ensure(t.Context())
	if mgr.covered.Load() {
		t.Error("covered although the CA issued nothing")
	}
	mgr.directoryURL = directory
	mgr.ensure(t.Context())
	if !mgr.covered.Load() {
		t.Error("not covered although the CA issued a certificate")
	}
}

// A sidecar that restarts while its certificate is due for renewal still
// covers the names, whatever keeps the renewal from succeeding, until the
// certificate expires.
func TestAFailedRenewalStillCovers(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	for name, remaining := range map[string]time.Duration{"valid": 24 * time.Hour, "expired": -time.Hour} {
		for failure, fail := range map[string]func(*manager){
			"the CA is out":               func(m *manager) { m.directoryURL = "http://127.0.0.1:1" },
			"no name reaches a router":    func(m *manager) { m.probe = testPublicProbeClient(t, "http://127.0.0.1:1") },
			"the front door does not run": func(m *manager) { m.httpPort = freePort(t) },
		} {
			t.Run(name+", "+failure, func(t *testing.T) {
				mgr := newTestManager(t, ca, testDomains)
				keyPEM, chainPEM := backdatedCert(t, ca, testDomains, -89*24*time.Hour, remaining)
				writeCertPair(t, mgr, keyPEM, chainPEM)
				fail(mgr)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				mgr.ensure(ctx)
				if got, want := mgr.covered.Load(), remaining > 0; got != want {
					t.Errorf("covered is %t, want %t", got, want)
				}
			})
		}
	}
}

// A sidecar that restarts with a certificate that is due for renewal covers
// its names while the CA keeps the renewal waiting, also where the certificate
// leaves out a name that reaches no router.
func TestARenewalInFlightDoesNotHoldCoverage(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	for name, inCertificate := range map[string][]string{"every name": testDomains, "the names that reach a router": testDomains[:1]} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mgr := newTestManager(t, ca, testDomains)
			keyPEM, chainPEM := backdatedCert(t, ca, inCertificate, -89*24*time.Hour, 24*time.Hour)
			writeCertPair(t, mgr, keyPEM, chainPEM)
			front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !slices.Contains(inCertificate, r.Host) {
					http.NotFound(w, r)
					return
				}
				mgr.handler().ServeHTTP(w, r)
			}))
			t.Cleanup(front.Close)
			mgr.probe = testPublicProbeClient(t, front.URL)
			asked := make(chan struct{}, 1)
			stalled := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				select {
				case asked <- struct{}{}:
				default:
				}
				<-r.Context().Done()
			}))
			t.Cleanup(stalled.Close)
			mgr.directoryURL = stalled.URL

			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { mgr.run(ctx); close(done) }()
			defer func() { cancel(); <-done }()
			select {
			case <-asked:
			case <-time.After(30 * time.Second):
				t.Fatal("the renewal never reached the CA")
			}
			if !mgr.covered.Load() {
				t.Error("not covered while the renewal waits for the CA")
			}
		})
	}
}

// A certificate kept for a name that a probe missed does not cover a name the
// manifest gained.
func TestAKeptCertificateDoesNotCoverANewHost(t *testing.T) {
	t.Parallel()
	mgr, publication := newRouteFollower(t)
	mgr.ensure(t.Context())
	if !mgr.covered.Swap(false) {
		t.Fatal("the launch hostnames got no certificate")
	}
	var missed atomic.Bool
	missed.Store(true)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == testDomains[0] && missed.Load() {
			http.NotFound(w, r)
			return
		}
		mgr.handler().ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	mgr.probe = testPublicProbeClient(t, front.URL)
	publication.apply(t, "route.example")
	mgr.followRouteManifest()
	mgr.ensure(t.Context())
	if mgr.covered.Load() {
		t.Error("covered without the manifest's host")
	}
	missed.Store(false)
	mgr.ensure(t.Context())
	if !mgr.covered.Load() {
		t.Error("not covered although every name was ordered")
	}
}

func awaitCovered(t *testing.T, mgr *manager) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !mgr.covered.Load(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the certificate never covered the names")
		}
	}
}

// awaitCertificateFor waits for a CA-issued certificate on disk whose names
// are exactly want, which is sorted.
func awaitCertificateFor(t *testing.T, mgr *manager, want []string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		leaf, err := mgr.diskLeaf()
		if err == nil && !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) && slices.Equal(slices.Sorted(slices.Values(leaf.DNSNames)), want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no certificate for %v was issued", want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readCertificate(t *testing.T, mgr *manager) []byte {
	t.Helper()
	chain, err := os.ReadFile(mgr.certPath())
	if err != nil {
		t.Fatal(err)
	}
	return chain
}
