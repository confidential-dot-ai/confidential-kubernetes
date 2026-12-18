package routing

import (
	"bytes"
	"crypto/x509"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

func warmBoundBackend(t *testing.T) (*fixture, *testBackend, *fakeBindings) {
	t.Helper()
	f := newFixture(t)
	web := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
	f.apply(t, simpleManifest(1, web.addr()))
	if err := f.transports.dropMeshPools(); err != nil {
		t.Fatal(err)
	}
	bindings := newFakeBindings(map[string]Binding{"bound": f.bound(t)})
	f.proxy = NewProxy(ProxyConfig{State: f.state, Transports: f.transports, Bindings: bindings})
	if w := f.getOn("bound"); w.Code != http.StatusOK {
		t.Fatalf("first request = %d %q", w.Code, w.Body.String())
	}
	connection := web.seen().remoteAddr
	if w := f.getOn("bound"); w.Code != http.StatusOK {
		t.Fatalf("second request = %d %q", w.Code, w.Body.String())
	}
	if got := web.seen().remoteAddr; got != connection {
		t.Fatalf("backend connection = %q, want reused %q", got, connection)
	}
	return f, web, bindings
}

func TestBoundRequestRefusesRenewalOnAWarmBackend(t *testing.T) {
	t.Parallel()
	f, web, bindings := warmBoundBackend(t)
	original := f.routerLeaf
	f.renew(t, issueStampedLeaf(t, f.mesh, "router", digestOf(0x43)))
	w := f.getOn("bound")
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != types.ErrorCodeRouterDigestChanged {
		t.Fatalf("request after renewal = %d %q, want 503 router_digest_changed", w.Code, w.Body.String())
	}
	if bindings.refused["bound"] != types.ErrorCodeRouterDigestChanged {
		t.Fatalf("binding refusal = %q, want router_digest_changed", bindings.refused["bound"])
	}
	f.renew(t, original)
	if w := f.getOn("bound"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("request on the refused binding after restoring its leaf = %d, want 503", w.Code)
	}
	if hits := web.hits.Load(); hits != 2 {
		t.Fatalf("backend requests = %d, want only the two warmup requests", hits)
	}
}

func TestBoundRequestAcceptsRenewalUnderTheSameDigest(t *testing.T) {
	t.Parallel()
	f, web, _ := warmBoundBackend(t)
	connection := web.seen().remoteAddr
	f.renew(t, issueLeaf(t, f.mesh, "router"))
	if w := f.getOn("bound"); w.Code != http.StatusOK {
		t.Fatalf("request after renewal under the same digest = %d %q, want 200", w.Code, w.Body.String())
	}
	if got := web.seen().remoteAddr; got != connection {
		t.Fatalf("backend connection = %q, want reused %q", got, connection)
	}
}

func TestBoundRequestWaitsForReadableCredentialsOnAWarmBackend(t *testing.T) {
	t.Parallel()
	f, web, bindings := warmBoundBackend(t)
	f.publish(t, "garbage")
	if w := f.getOn("bound"); w.Code != http.StatusBadGateway {
		t.Fatalf("request with unreadable credentials = %d %q, want 502", w.Code, w.Body.String())
	}
	if hits := web.hits.Load(); hits != 2 {
		t.Fatalf("backend requests = %d, want only the two warmup requests", hits)
	}
	if len(bindings.refused) != 0 {
		t.Fatalf("binding refusals = %v, want none after a read failure", bindings.refused)
	}
	f.publish(t, caPEM(f.mesh))
	if w := f.getOn("bound"); w.Code != http.StatusOK {
		t.Fatalf("request after restoring credentials = %d %q, want 200", w.Code, w.Body.String())
	}
}

func TestBoundRequestRefusesADamagedStampOnAWarmBackend(t *testing.T) {
	t.Parallel()
	f, web, _ := warmBoundBackend(t)
	f.renew(t, damagedStampLeaf(t))
	w := f.getOn("bound")
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != types.ErrorCodeRouterDigestChanged {
		t.Fatalf("request with a damaged stamp = %d %q, want 503 router_digest_changed", w.Code, w.Body.String())
	}
	if hits := web.hits.Load(); hits != 2 {
		t.Fatalf("backend requests = %d, want only the two warmup requests", hits)
	}
}

func TestRouteChangePrecedesUnreadableRouterCredentials(t *testing.T) {
	t.Parallel()
	f, web, _ := warmBoundBackend(t)
	f.apply(t, simpleManifest(2, web.addr()))
	f.publish(t, "garbage")
	w := f.getOn("bound")
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != types.ErrorCodeRouteDigestChanged {
		t.Fatalf("request with changed routes = %d %q, want 503 route_digest_changed", w.Code, w.Body.String())
	}
}

func TestTunnelRefusesRenewalOnAWarmBackend(t *testing.T) {
	t.Parallel()
	f, web, bindings := warmBoundBackend(t)
	bound := bindings.entries["bound"]
	req := types.TunnelRequest{Method: http.MethodGet, Path: "/", Headers: []types.HeaderField{{Name: "Host", Value: testHost}}}
	connection := web.seen().remoteAddr
	resp, err := forwardAll(f.proxy, outerRequest(testHost), req, bound)
	if err != nil || resp.Status != http.StatusOK {
		t.Fatalf("tunnel request = %d, %v, want 200", resp.Status, err)
	}
	if got := web.seen().remoteAddr; got != connection {
		t.Fatalf("tunnel backend connection = %q, want reused %q", got, connection)
	}
	f.renew(t, issueStampedLeaf(t, f.mesh, "router", digestOf(0x43)))
	_, err = forwardAll(f.proxy, outerRequest(testHost), req, bound)
	var changed *BindingChangedError
	if !errors.As(err, &changed) || changed.Code != types.ErrorCodeRouterDigestChanged {
		t.Fatalf("tunnel after renewal = %v, want router_digest_changed", err)
	}
	if hits := web.hits.Load(); hits != 3 {
		t.Fatalf("backend requests = %d, want only the three warmup requests", hits)
	}
}

func TestTunnelWaitsForReadableCredentialsOnAWarmBackend(t *testing.T) {
	t.Parallel()
	f, web, bindings := warmBoundBackend(t)
	bound := bindings.entries["bound"]
	req := types.TunnelRequest{Method: http.MethodGet, Path: "/", Headers: []types.HeaderField{{Name: "Host", Value: testHost}}}
	f.publish(t, "garbage")
	_, err := forwardAll(f.proxy, outerRequest(testHost), req, bound)
	var changed *BindingChangedError
	if err == nil || errors.As(err, &changed) {
		t.Fatalf("tunnel with unreadable credentials = %v, want a temporary failure", err)
	}
	if hits := web.hits.Load(); hits != 2 {
		t.Fatalf("backend requests = %d, want only the two warmup requests", hits)
	}
	f.publish(t, caPEM(f.mesh))
	resp, err := forwardAll(f.proxy, outerRequest(testHost), req, bound)
	if err != nil || resp.Status != http.StatusOK {
		t.Fatalf("tunnel after restoring credentials = %d, %v, want 200", resp.Status, err)
	}
}

// TestTunnelHoldsToTheRouteDigestsItNames: a tunnelled request holds to the
// route digests it names in place of its session's, and a refusal carries the
// applied digest.
func TestTunnelHoldsToTheRouteDigestsItNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		changed bool
		expect  func(old, applied []byte) [][]byte
		refused bool
	}{
		{name: "none named, unchanged", expect: func(_, _ []byte) [][]byte { return nil }},
		{name: "none named, changed", changed: true, expect: func(_, _ []byte) [][]byte { return nil }, refused: true},
		{name: "the new one named", changed: true, expect: func(_, applied []byte) [][]byte { return [][]byte{applied} }},
		{name: "only the old one named", changed: true, expect: func(old, _ []byte) [][]byte { return [][]byte{old} }, refused: true},
		{name: "both named, unchanged", expect: func(old, _ []byte) [][]byte { return [][]byte{old, digestOf(0x99)} }},
		{name: "both named, changed", changed: true, expect: func(old, applied []byte) [][]byte { return [][]byte{old, applied} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			web := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
			f.apply(t, simpleManifest(1, web.addr()))
			bound := f.bound(t)
			if tc.changed {
				f.apply(t, simpleManifest(2, web.addr()))
			}
			applied := f.state.Current().Signed.Digest()
			req := types.TunnelRequest{
				Method:      http.MethodGet,
				Path:        "/",
				Headers:     []types.HeaderField{{Name: "Host", Value: testHost}},
				ExpectRoute: tc.expect(bound.RouteDigest[:], applied[:]),
			}
			resp, err := forwardAll(f.proxy, outerRequest(testHost), req, bound)
			var changed *BindingChangedError
			switch {
			case !tc.refused && (err != nil || resp.Status != http.StatusOK):
				t.Fatalf("Forward() = %d, %v, want 200", resp.Status, err)
			case tc.refused && (!errors.As(err, &changed) || changed.Code != types.ErrorCodeRouteDigestChanged):
				t.Fatalf("Forward() = %v, want %s", err, types.ErrorCodeRouteDigestChanged)
			case tc.refused && !bytes.Equal(changed.RouteDigest, applied[:]):
				t.Fatalf("refusal route digest = %x, want the applied %x", changed.RouteDigest, applied)
			case tc.refused && web.hits.Load() != 0:
				t.Fatal("a refused request reached the backend")
			}
		})
	}
}

// TestTunnelHoldsToTheRouterDigestsItNames: a tunnelled request holds to the
// router digests it names; an empty one names an unstamped router. A refusal
// carries the credential compared against, and a request routed after a
// renewal never takes a connection pooled under the previous digest.
func TestTunnelHoldsToTheRouterDigestsItNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		renewed bool
		expect  [][]byte
		refused bool
	}{
		{name: "none named, renewed", renewed: true, refused: true},
		{name: "the new one named", renewed: true, expect: [][]byte{{}}},
		{name: "only the old one named", renewed: true, expect: [][]byte{testDigest}, refused: true},
		{name: "both named, not renewed", expect: [][]byte{testDigest, {}}},
		{name: "both named, renewed", renewed: true, expect: [][]byte{testDigest, {}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, web, bindings := warmBoundBackend(t)
			warm := web.seen().remoteAddr
			if tc.renewed {
				f.renew(t, issueLeaf(t, f.mesh, ""))
			}
			req := types.TunnelRequest{
				Method:       http.MethodGet,
				Path:         "/",
				Headers:      []types.HeaderField{{Name: "Host", Value: testHost}},
				ExpectRouter: tc.expect,
			}
			resp, err := forwardAll(f.proxy, outerRequest(testHost), req, bindings.entries["bound"])
			if tc.refused {
				var changed *BindingChangedError
				if !errors.As(err, &changed) || changed.Code != types.ErrorCodeRouterDigestChanged {
					t.Fatalf("Forward() = %v, want %s", err, types.ErrorCodeRouterDigestChanged)
				}
				certs, err := certutil.ParsePEMCertificates([]byte(changed.TACertPEM))
				if err != nil || len(certs) != 2 || !bytes.Equal(certs[0].Raw, f.routerLeaf.Certificate[0]) || !certs[1].Equal(f.mesh.Cert) {
					t.Fatalf("refusal ta_cert_pem = %d certificates, %v, want the renewed leaf and the mesh CA", len(certs), err)
				}
				if hits := web.hits.Load(); hits != 2 {
					t.Fatalf("backend requests = %d, want only the two warmup requests", hits)
				}
				return
			}
			if err != nil || resp.Status != http.StatusOK {
				t.Fatalf("Forward() = %d, %v, want 200", resp.Status, err)
			}
			seen := web.seen()
			if got := seen.remoteAddr != warm; got != tc.renewed {
				t.Fatalf("new backend connection = %v, want %v", got, tc.renewed)
			}
			if !bytes.Equal(seen.clientCert.Raw, f.routerLeaf.Certificate[0]) {
				t.Fatal("backend connection presents another router leaf than the published one")
			}
		})
	}
}

// TestHoldsToRouterRefusesTheDamagedStampMarker: the value a damaged router
// stamp is tracked under matches no digest a request names.
func TestHoldsToRouterRefusesTheDamagedStampMarker(t *testing.T) {
	t.Parallel()
	bound := Binding{RouterDigest: string(testDigest)}
	tests := []struct {
		name    string
		expect  [][]byte
		current string
		want    bool
	}{
		{name: "the damaged marker named", expect: [][]byte{[]byte(damagedRouterStamp)}, current: damagedRouterStamp},
		{name: "the current digest named", expect: [][]byte{testDigest}, current: string(testDigest), want: true},
		{name: "none named, bound to the current digest", current: string(testDigest), want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := types.TunnelRequest{ExpectRouter: tc.expect}
			if got := holdsToRouter(req, bound, tc.current); got != tc.want {
				t.Fatalf("holdsToRouter() = %t, want %t", got, tc.want)
			}
		})
	}
}

// TestTunnelRoutesAcrossARenewalBeforeTheDial: a leaf renewed after Forward
// admitted a request and before its dial routes the request again under the
// renewed digest if the request names it, and otherwise refuses it with the
// renewed credential.
func TestTunnelRoutesAcrossARenewalBeforeTheDial(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		expect  [][]byte
		refused bool
	}{
		{name: "both named", expect: [][]byte{testDigest, {}}},
		{name: "only the old one named", expect: [][]byte{testDigest}, refused: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			web := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
			f.apply(t, simpleManifest(1, web.addr()))
			bound := f.bound(t)
			before, err := f.identity.Credential()
			if err != nil {
				t.Fatal(err)
			}
			f.renew(t, issueLeaf(t, f.mesh, ""))
			var reads atomic.Int32
			f.transports.cfg.MeshIdentity = func() (MeshCredential, error) {
				if reads.Add(1) == 1 {
					return before, nil
				}
				return f.identity.Credential()
			}
			req := types.TunnelRequest{
				Method:       http.MethodPost,
				Path:         "/",
				Headers:      []types.HeaderField{{Name: "Host", Value: testHost}},
				Body:         []byte("payload"),
				ExpectRouter: tc.expect,
			}
			resp, err := forwardAll(f.proxy, outerRequest(testHost), req, bound)
			if tc.refused {
				var changed *BindingChangedError
				if !errors.As(err, &changed) || changed.Code != types.ErrorCodeRouterDigestChanged {
					t.Fatalf("Forward() = %v, want %s", err, types.ErrorCodeRouterDigestChanged)
				}
				certs, err := certutil.ParsePEMCertificates([]byte(changed.TACertPEM))
				if err != nil || len(certs) != 2 || !bytes.Equal(certs[0].Raw, f.routerLeaf.Certificate[0]) {
					t.Fatalf("refusal ta_cert_pem = %d certificates, %v, want the renewed leaf and the mesh CA", len(certs), err)
				}
				if hits := web.hits.Load(); hits != 0 {
					t.Fatalf("backend requests = %d, want 0", hits)
				}
				return
			}
			if err != nil || resp.Status != http.StatusOK {
				t.Fatalf("Forward() = %d, %v, want 200", resp.Status, err)
			}
			if seen := web.seen(); !bytes.Equal(seen.clientCert.Raw, f.routerLeaf.Certificate[0]) {
				t.Fatal("backend connection presents another router leaf than the renewed one")
			}
		})
	}
}

// TestTunnelGivesUpOnARouterLeafThatKeepsRenewing: a request whose router
// leaf renews before every dial ends unsent after renewalAttempts tries.
func TestTunnelGivesUpOnARouterLeafThatKeepsRenewing(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	web := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
	f.apply(t, simpleManifest(1, web.addr()))
	bound := f.bound(t)
	stamped, err := f.identity.Credential()
	if err != nil {
		t.Fatal(err)
	}
	f.renew(t, issueLeaf(t, f.mesh, ""))
	f.transports.cfg.MeshIdentity = renewingCredential(stamped, f.identity, 4*renewalAttempts)
	req := types.TunnelRequest{
		Method:       http.MethodGet,
		Path:         "/",
		Headers:      []types.HeaderField{{Name: "Host", Value: testHost}},
		ExpectRouter: [][]byte{testDigest, {}},
	}

	_, err = forwardAll(f.proxy, outerRequest(testHost), req, bound)
	if !errors.Is(err, errRouterRenewed) {
		t.Fatalf("Forward() = %v, want %v", err, errRouterRenewed)
	}
	if hits := web.hits.Load(); hits != 0 {
		t.Fatalf("backend requests = %d, want 0", hits)
	}
}

// renewingCredential alternates between before and the identity's current
// credential on each read, then settles on the current one after reads reads.
func renewingCredential(before MeshCredential, identity *MeshIdentity, reads int32) CredentialSource {
	var n atomic.Int32
	return func() (MeshCredential, error) {
		if read := n.Add(1); read <= reads && read%2 == 1 {
			return before, nil
		}
		return identity.Credential()
	}
}

// TestTunnelRefusalNeedsTheLeafsIssuer: a router digest refusal carries the
// mesh CA that issued the leaf, so a credential without it fails the request
// as a credential failure, never as a refusal without that CA.
func TestTunnelRefusalNeedsTheLeafsIssuer(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	web := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
	f.apply(t, simpleManifest(1, web.addr()))
	bound := f.bound(t)
	f.renew(t, issueLeaf(t, f.mesh, ""))
	renewed, err := f.identity.Credential()
	if err != nil {
		t.Fatal(err)
	}
	renewed.MeshCAs = []*x509.Certificate{newCA(t, "other mesh").Cert}
	f.transports.cfg.MeshIdentity = func() (MeshCredential, error) { return renewed, nil }
	req := types.TunnelRequest{Method: http.MethodGet, Path: "/", Headers: []types.HeaderField{{Name: "Host", Value: testHost}}}
	_, err = forwardAll(f.proxy, outerRequest(testHost), req, bound)
	var changed *BindingChangedError
	if err == nil || errors.As(err, &changed) {
		t.Fatalf("Forward() = %v, want a credential failure", err)
	}
	if hits := web.hits.Load(); hits != 0 {
		t.Fatalf("backend requests = %d, want 0", hits)
	}
}
