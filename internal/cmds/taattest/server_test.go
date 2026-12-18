package taattest

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// backendFunc adapts a function to Router's Forward and Acquire. It ignores
// the session's binding: these tests are of the channel, not of routing.
type backendFunc func(outer *http.Request, req types.TunnelRequest) (routing.TunnelResponse, error)

func (f backendFunc) Forward(outer *http.Request, req types.TunnelRequest, _ routing.Binding) (routing.TunnelResponse, error) {
	return f(outer, req)
}

// respond is a backend response with a body held in memory.
func respond(status int, body string, headers ...types.HeaderField) routing.TunnelResponse {
	return routing.TunnelResponse{
		Head: types.TunnelResponseHead{Status: status, Headers: headers},
		Body: io.NopCloser(strings.NewReader(body)),
	}
}

func (backendFunc) Acquire(string, int64) (func(), bool) { return func() {}, true }

// SyncRouterDigest is that of the unstamped test mesh identities.
func (backendFunc) SyncRouterDigest(string) (string, error) { return "", nil }

// echoBackend reflects the request, for tests of the channel rather than of
// routing.
var echoBackend = backendFunc(func(_ *http.Request, req types.TunnelRequest) (routing.TunnelResponse, error) {
	return respond(http.StatusOK, fmt.Sprintf("%s %s: %s", req.Method, req.Path, req.Body)), nil
})

// testRouter gates sessions by a real State and forwards tunnel requests to
// backendFunc, for tests of the channel rather than of routing.
type testRouter struct {
	*routing.State
	backendFunc
}

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	identity := writeTestMeshIdentity(t)
	srv := NewServer(Config{
		Routes:               testRoutes(t),
		Evidence:             fixedEvidence{},
		FrontDoorMode:        types.FrontDoorModeTA,
		MeshIdentityCertFile: identity.certFile,
		MeshIdentityKeyFile:  identity.keyFile,
		MeshIdentityCAFile:   identity.caFile,
		Bindings:             NewBindings(),
	})
	return httptest.NewServer(srv.Handler())
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// postAttestPQ POSTs the client-first attest-pq request and returns the raw
// HTTP response.
func postAttestPQ(t *testing.T, base string, body []byte) *http.Response {
	t.Helper()
	resp, err := http.Post(base+"/.well-known/c8s/attest-pq", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// fetchBundle establishes an attest-pq exchange with the given client key and
// nonce and returns the decoded bundle.
func fetchBundle(t *testing.T, base string, ck *overenc.ClientKey, nonce []byte) types.AttestationBundle {
	t.Helper()
	return fetchBundleFor(t, base, types.AttestPQRequest{
		Nonce:   b64url(nonce),
		XWingEK: b64url(ck.EncapsulationKey()),
	})
}

// fetchBundleFor posts req to attest-pq and returns the decoded bundle.
func fetchBundleFor(t *testing.T, base string, req types.AttestPQRequest) types.AttestationBundle {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	resp := postAttestPQ(t, base, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("attestation status %d", resp.StatusCode)
	}
	var b types.AttestationBundle
	if err := json.NewDecoder(resp.Body).Decode(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

// holderFromBundle does what a real client does after verifying the bundle:
// recompute the identity transcript from the served chain, decapsulate the
// server's ciphertext, and derive the session's holder end.
func holderFromBundle(t *testing.T, bundle types.AttestationBundle, ck *overenc.ClientKey, nonce []byte) (*overenc.Holder, string) {
	t.Helper()
	return holderOfKind(t, bundle, ck, nonce, overenc.NewHolder)
}

// holderOfKind is holderFromBundle deriving the holder with newHolder: a
// client derives the kind it asked for, never the one the bundle states.
func holderOfKind(t *testing.T, bundle types.AttestationBundle, ck *overenc.ClientKey, nonce []byte, newHolder func(sharedSecret, transcriptHash, sessionID []byte) (*overenc.Holder, error)) (*overenc.Holder, string) {
	t.Helper()
	ct, err := base64.RawURLEncoding.DecodeString(bundle.XWingCT)
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := base64.RawURLEncoding.DecodeString(bundle.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := certutil.ParsePEMCertificates([]byte(bundle.TACertPEM))
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 {
		t.Fatalf("bundle chain has %d certs, want leaf + issuing CA", len(certs))
	}
	// The served field stands in for a client's pin here; the handshake tests
	// assert report_data against the digest they applied.
	routeDigest, err := hex.DecodeString(bundle.RouteDigest)
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := overenc.IdentityTranscriptHash(bundle.FrontDoorMode, ck.EncapsulationKey(), ct, sessionID, nonce, certs[0].Raw, certs[1].Raw, routeDigest)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := ck.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := newHolder(ss, transcript, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	return holder, bundle.SessionID
}

func establishSession(t *testing.T, base string, nonce []byte) (*overenc.Holder, string) {
	t.Helper()
	ck, err := overenc.GenerateClientKey()
	if err != nil {
		t.Fatal(err)
	}
	bundle := fetchBundle(t, base, ck, nonce)
	return holderFromBundle(t, bundle, ck, nonce)
}

// establishFollowingSession is establishSession for a following session.
func establishFollowingSession(t *testing.T, base string, nonce []byte) (*overenc.Holder, string) {
	t.Helper()
	ck, err := overenc.GenerateClientKey()
	if err != nil {
		t.Fatal(err)
	}
	bundle := fetchBundleFor(t, base, types.AttestPQRequest{
		Nonce:         b64url(nonce),
		XWingEK:       b64url(ck.EncapsulationKey()),
		FollowDigests: true,
	})
	if !bundle.FollowDigests {
		t.Fatal("the bundle of a following session does not say so")
	}
	return holderOfKind(t, bundle, ck, nonce, overenc.NewFollowingHolder)
}

func TestFullFlowOverEncryptedEcho(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	nonce := make([]byte, 32)
	rand.Read(nonce)
	ck, err := overenc.GenerateClientKey()
	if err != nil {
		t.Fatal(err)
	}
	bundle := fetchBundle(t, ts.URL, ck, nonce)

	if bundle.Version != types.BindingAttestPQ || bundle.Platform != "snp" || bundle.Generation != "genoa" {
		t.Fatalf("unexpected bundle header: %+v", bundle)
	}
	if bundle.IdentityProof == nil {
		t.Fatalf("bundle is not identity-bound: %+v", bundle)
	}
	if bundle.SessionIdleTTL != 300 || bundle.SessionMaxAge != uint64(defaultSessionMaxAge/time.Second) {
		t.Fatalf("bundle lifetimes = %d s idle, %d s in all, want the defaults 300 and %d", bundle.SessionIdleTTL, bundle.SessionMaxAge, uint64(defaultSessionMaxAge/time.Second))
	}
	if bundle.Nonce != b64url(nonce) {
		t.Fatal("nonce not echoed")
	}
	if bundle.XWingEK != b64url(ck.EncapsulationKey()) {
		t.Fatal("encapsulation key not echoed")
	}
	ct, _ := base64.RawURLEncoding.DecodeString(bundle.XWingCT)
	if len(ct) != overenc.XWingCTBytes {
		t.Fatalf("xwing_ct = %d bytes, want %d", len(ct), overenc.XWingCTBytes)
	}
	sessionID, _ := base64.RawURLEncoding.DecodeString(bundle.SessionID)
	if len(sessionID) != overenc.SessionIDBytes {
		t.Fatalf("session_id = %d bytes, want %d", len(sessionID), overenc.SessionIDBytes)
	}

	channel, id := holderFromBundle(t, bundle, ck, nonce)

	// Over-encrypted tunnel: seal a full request envelope, open the response.
	resp := tunnel(t, ts.URL, channel, id, types.TunnelRequest{
		Method:  "POST",
		Path:    "/v1/echo",
		Headers: []types.HeaderField{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte("hi enclave"),
	})
	if resp.Status != http.StatusOK {
		t.Fatalf("tunnel response status %d", resp.Status)
	}
	if !strings.Contains(string(resp.Body), "hi enclave") {
		t.Fatalf("echo did not round-trip: %q", resp.Body)
	}
}

// tunnelReply is a sealed tunnel response, opened and read whole.
type tunnelReply struct {
	Status  int
	Headers []types.HeaderField
	Body    []byte
}

// sealTunnelRequest seals req as a client does.
func sealTunnelRequest(t *testing.T, h *overenc.Holder, req types.TunnelRequest) *overenc.SealedRequest {
	t.Helper()
	plain, err := cbor.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := h.SealRequest(plain)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// postTunnelBody posts a sealed request body on session.
func postTunnelBody(t *testing.T, base, sessionID string, body []byte) *http.Response {
	t.Helper()
	httpReq, err := http.NewRequest(http.MethodPost, base+tunnelEndpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set(sessionHeader, sessionID)
	httpReq.Header.Set("Content-Type", "application/octet-stream")
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	return httpResp
}

// openTunnelReply opens the sealed response to sealed and reads it whole.
func openTunnelReply(t *testing.T, sealed *overenc.SealedRequest, body io.Reader) tunnelReply {
	t.Helper()
	h, rest, err := sealed.OpenResponse(body)
	if err != nil {
		t.Fatalf("open tunnel response: %v", err)
	}
	all, err := io.ReadAll(rest)
	if err != nil {
		t.Fatalf("read tunnel response body: %v", err)
	}
	return tunnelReply{Status: h.Status, Headers: h.Headers, Body: all}
}

// tunnel seals req, posts it to the tunnel endpoint, and opens the response.
func tunnel(t *testing.T, base string, h *overenc.Holder, sessionID string, req types.TunnelRequest) tunnelReply {
	t.Helper()
	sealed := sealTunnelRequest(t, h, req)
	httpResp := postTunnelBody(t, base, sessionID, sealed.Body)
	defer httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("tunnel HTTP status %d", httpResp.StatusCode)
	}
	return openTunnelReply(t, sealed, httpResp.Body)
}

func postSealedTunnel(t *testing.T, base string, h *overenc.Holder, sessionID string, req types.TunnelRequest) *http.Response {
	t.Helper()
	return postTunnelBody(t, base, sessionID, sealTunnelRequest(t, h, req).Body)
}

// newBackendTestServer serves the channel in front of backend.
func newBackendTestServer(t *testing.T, backend backendFunc) *httptest.Server {
	t.Helper()
	identity := writeTestMeshIdentity(t)
	srv := NewServer(Config{
		Routes:               testRouter{State: testRoutes(t).State, backendFunc: backend},
		Evidence:             fixedEvidence{},
		FrontDoorMode:        types.FrontDoorModeTA,
		MeshIdentityCertFile: identity.certFile,
		MeshIdentityKeyFile:  identity.keyFile,
		MeshIdentityCAFile:   identity.caFile,
		Bindings:             NewBindings(),
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// TestTunnelForwardsTheOpenedRequest: the backend receives the sealed request
// as sent, with the outer Host and the channel's exporter in place of any
// client-supplied one, and its response is sealed back verbatim.
func TestTunnelForwardsTheOpenedRequest(t *testing.T) {
	var (
		gotHost string
		gotReq  types.TunnelRequest
	)
	ts := newBackendTestServer(t, backendFunc(func(outer *http.Request, req types.TunnelRequest) (routing.TunnelResponse, error) {
		gotHost, gotReq = outer.Host, req
		return respond(http.StatusCreated, "created", types.HeaderField{Name: "Set-Cookie", Value: "a=1"}, types.HeaderField{Name: "Set-Cookie", Value: "b=2"}), nil
	}))

	nonce := make([]byte, 32)
	rand.Read(nonce)
	channel, sessionID := establishSession(t, ts.URL, nonce)

	resp := tunnel(t, ts.URL, channel, sessionID, types.TunnelRequest{
		Method: "PUT",
		Path:   "/v1/data",
		Headers: []types.HeaderField{
			{Name: "Authorization", Value: "Bearer sekret"},
			{Name: "X-Multi", Value: "one"},
			{Name: "X-Multi", Value: "two"},
			// A client-supplied exporter header must be stripped, never trusted.
			{Name: routing.ExporterHeader, Value: "spoofed"},
		},
		Body: []byte("payload"),
	})
	if resp.Status != http.StatusCreated || string(resp.Body) != "created" {
		t.Fatalf("sealed response = %d %q, want 201 \"created\"", resp.Status, resp.Body)
	}
	if got := headerValues(resp.Headers, "Set-Cookie"); len(got) != 2 || got[0] != "a=1" || got[1] != "b=2" {
		t.Fatalf("sealed Set-Cookie = %v, want [a=1 b=2]", got)
	}
	if want := strings.TrimPrefix(ts.URL, "http://"); gotHost != want {
		t.Fatalf("backend host = %q, want the tunnel request's Host %q", gotHost, want)
	}
	if gotReq.Method != "PUT" || gotReq.Path != "/v1/data" || string(gotReq.Body) != "payload" {
		t.Fatalf("backend request = %s %s %q, want PUT /v1/data \"payload\"", gotReq.Method, gotReq.Path, gotReq.Body)
	}
	if got := headerValues(gotReq.Headers, "Authorization"); len(got) != 1 || got[0] != "Bearer sekret" {
		t.Fatalf("backend Authorization = %q, want [Bearer sekret]", got)
	}
	if got := headerValues(gotReq.Headers, "X-Multi"); len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("backend X-Multi = %v, want [one two]", got)
	}
	if got := headerValues(gotReq.Headers, routing.ExporterHeader); len(got) != 1 || got[0] != b64url(channel.Exporter()) {
		t.Fatalf("backend exporter header = %q, want the channel exporter (spoofed value stripped)", got)
	}
}

// The pre-client-first GET shape returns the explicit 400.
func TestAttestPQGetReturns400(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/.well-known/c8s/attest-pq?nonce=" + b64url(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		resp.Body.Close()
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if e := decodeErr(t, resp); e.Error != types.ErrorCodeInvalidRequest {
		t.Fatalf("error code = %q", e.Error)
	}
}

func TestTunnelRejectsIdleExpiredSession(t *testing.T) {
	identity := writeTestMeshIdentity(t)
	srv := NewServer(Config{
		Routes:               testRoutes(t),
		Evidence:             fixedEvidence{},
		FrontDoorMode:        types.FrontDoorModeTA,
		MeshIdentityCertFile: identity.certFile,
		MeshIdentityKeyFile:  identity.keyFile,
		MeshIdentityCAFile:   identity.caFile,
		SessionTTL:           time.Millisecond,
		Bindings:             NewBindings(),
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	nonce := make([]byte, 32)
	rand.Read(nonce)
	channel, sessionID := establishSession(t, ts.URL, nonce)
	time.Sleep(5 * time.Millisecond)

	resp := postSealedTunnel(t, ts.URL, channel, sessionID, types.TunnelRequest{Method: "GET", Path: "/"})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for idle-expired session, got %d", resp.StatusCode)
	}
}

// A busy session still dies at the absolute lifetime: activity refreshes the
// idle TTL but never the max age.
func TestTunnelRejectsOverAgeSession(t *testing.T) {
	identity := writeTestMeshIdentity(t)
	srv := NewServer(Config{
		Routes:               testRoutes(t),
		Evidence:             fixedEvidence{},
		FrontDoorMode:        types.FrontDoorModeTA,
		MeshIdentityCertFile: identity.certFile,
		MeshIdentityKeyFile:  identity.keyFile,
		MeshIdentityCAFile:   identity.caFile,
		SessionTTL:           time.Minute,
		SessionMaxAge:        50 * time.Millisecond,
		Bindings:             NewBindings(),
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	nonce := make([]byte, 32)
	rand.Read(nonce)
	channel, sessionID := establishSession(t, ts.URL, nonce)

	// Keep the session busy past its absolute lifetime.
	deadline := time.Now().Add(120 * time.Millisecond)
	sawExpiry := false
	for time.Now().Before(deadline) {
		resp := postSealedTunnel(t, ts.URL, channel, sessionID, types.TunnelRequest{Method: "GET", Path: "/"})
		code := resp.StatusCode
		resp.Body.Close()
		if code == http.StatusUnauthorized {
			sawExpiry = true
			break
		}
		if code != http.StatusOK {
			t.Fatalf("unexpected tunnel status %d", code)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sawExpiry {
		t.Fatal("session survived its absolute max age under constant use")
	}
}

func TestAppRequiresSession(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/.well-known/c8s/tunnel", "application/json", strings.NewReader(`{"seq":1,"ct":"BB"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session, got %d", resp.StatusCode)
	}
}

// failingProvider always fails, to exercise the evidence-unavailable paths.
type failingProvider struct{}

func (failingProvider) Evidence(context.Context, []byte) (json.RawMessage, string, string, error) {
	return nil, "", "", errors.New("no TEE here")
}

func decodeErr(t *testing.T, resp *http.Response) types.ErrorResponse {
	t.Helper()
	defer resp.Body.Close()
	var e types.ErrorResponse
	if err := json.NewDecoder(resp.Body).Decode(&e); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAttestPQRejectsBadRequests(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	validEK := b64url(make([]byte, overenc.XWingEKBytes))
	tests := []struct {
		name string
		body string
	}{
		{"not JSON", "{nope"},
		{"missing nonce", `{"xwing_ek":"` + validEK + `"}`},
		{"nonce not base64url", `{"nonce":"!!!","xwing_ek":"` + validEK + `"}`},
		{"nonce too short", `{"nonce":"` + b64url(make([]byte, nonceBytes-1)) + `","xwing_ek":"` + validEK + `"}`},
		{"nonce too long", `{"nonce":"` + b64url(make([]byte, nonceBytes+1)) + `","xwing_ek":"` + validEK + `"}`},
		{"missing ek", `{"nonce":"` + b64url(make([]byte, nonceBytes)) + `"}`},
		{"ek not base64url", `{"nonce":"` + b64url(make([]byte, nonceBytes)) + `","xwing_ek":"!!!"}`},
		{"ek too short", `{"nonce":"` + b64url(make([]byte, nonceBytes)) + `","xwing_ek":"` + b64url(make([]byte, overenc.XWingEKBytes-1)) + `"}`},
		{"ek too long", `{"nonce":"` + b64url(make([]byte, nonceBytes)) + `","xwing_ek":"` + b64url(make([]byte, overenc.XWingEKBytes+1)) + `"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := postAttestPQ(t, ts.URL, []byte(tc.body))
			if resp.StatusCode != http.StatusBadRequest {
				resp.Body.Close()
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			if e := decodeErr(t, resp); e.Error != types.ErrorCodeInvalidRequest {
				t.Fatalf("error code = %q", e.Error)
			}
		})
	}
}

// TestTACertRouteAbsentWithoutCert: the optional ta-cert endpoint must not be
// mounted when no cert was supplied.
func TestTACertRouteAbsentWithoutCert(t *testing.T) {
	srv := NewServer(Config{Routes: testRoutes(t), Evidence: failingProvider{}, Bindings: NewBindings()})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/.well-known/c8s/ta-cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 when no Trust Authority cert is configured", resp.StatusCode)
	}
}

// An evidence provider that cannot produce a quote is a 502 with the versioned
// unavailable code on both split endpoints.
func TestAttestationEvidenceUnavailable(t *testing.T) {
	identity := writeTestMeshIdentity(t)
	srv := NewServer(Config{
		Routes:               testRoutes(t),
		Evidence:             failingProvider{},
		FrontDoorMode:        types.FrontDoorModeTA,
		ServingCertFile:      identity.certFile,
		MeshIdentityCertFile: identity.certFile,
		MeshIdentityKeyFile:  identity.keyFile,
		MeshIdentityCAFile:   identity.caFile,
		Bindings:             NewBindings(),
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	nonce := make([]byte, 32)
	rand.Read(nonce)
	ck, err := overenc.GenerateClientKey()
	if err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(types.AttestPQRequest{Nonce: b64url(nonce), XWingEK: b64url(ck.EncapsulationKey())})
	pqResp := postAttestPQ(t, ts.URL, body)
	if pqResp.StatusCode != http.StatusBadGateway {
		pqResp.Body.Close()
		t.Fatalf("attest-pq: status = %d, want 502", pqResp.StatusCode)
	}
	if e := decodeErr(t, pqResp); e.Error != types.ErrorCodeAttestationUnavailable {
		t.Fatalf("attest-pq: error code = %q", e.Error)
	}

	lbResp, err := http.Get(ts.URL + "/.well-known/c8s/attest-lb?nonce=" + b64url(nonce))
	if err != nil {
		t.Fatal(err)
	}
	if lbResp.StatusCode != http.StatusBadGateway {
		lbResp.Body.Close()
		t.Fatalf("attest-lb: status = %d, want 502", lbResp.StatusCode)
	}
	if e := decodeErr(t, lbResp); e.Error != types.ErrorCodeAttestationUnavailable {
		t.Fatalf("attest-lb: error code = %q", e.Error)
	}
}

// sealAt seals plaintext for session as the wire format defines it, under
// request id and timestamp, independently of overenc.
func sealAt(t *testing.T, sessionID, requestSecret []byte, id [16]byte, timestamp uint64, plaintext []byte) []byte {
	t.Helper()
	salt := binary.BigEndian.AppendUint64(append([]byte(nil), id[:]...), timestamp)
	key, err := hkdf.Key(sha256.New, requestSecret, salt, "c8s-verify/v2/c2s", 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad := append([]byte("c8s-verify/v2/tunnel-request"), sessionID...)
	aad = append(aad, id[:]...)
	aad = binary.BigEndian.AppendUint64(aad, timestamp)
	aad = append(aad, 0x01)
	body := binary.BigEndian.AppendUint64(append([]byte(nil), id[:]...), timestamp)
	return aead.Seal(body, make([]byte, 12), plaintext, aad)
}

// sealedGet is GET / sealed at timestamp under a fresh request ID.
func sealedGet(t *testing.T, sessionID, requestSecret []byte, timestamp uint64) []byte {
	t.Helper()
	var id [16]byte
	rand.Read(id[:])
	plain, err := cbor.Marshal(types.TunnelRequest{Method: "GET", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	return sealAt(t, sessionID, requestSecret, id, timestamp, plain)
}

// TestTunnelRefusesUnauthenticatedRequests: a request that fails before it
// authenticates gets an unsealed error.
func TestTunnelRefusesUnauthenticatedRequests(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	random := make([]byte, 64)
	rand.Read(random)
	tests := []struct {
		name string
		body []byte
	}{
		{name: "too short", body: []byte("short")},
		{name: "does not authenticate", body: random},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, sessionID := establishSession(t, ts.URL, testNonce(t))
			resp := postTunnelBody(t, ts.URL, sessionID, tc.body)
			if resp.StatusCode != http.StatusBadRequest {
				resp.Body.Close()
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			if e := decodeErr(t, resp); e.Error != types.ErrorCodeChannelError {
				t.Fatalf("error code = %q, want %q", e.Error, types.ErrorCodeChannelError)
			}
		})
	}
}

// TestTunnelSealsRefusals: a request refused after it authenticates gets a
// sealed refusal its holder opens as one, and the refusal changes nothing a
// later request sees.
func TestTunnelSealsRefusals(t *testing.T) {
	getRoot := types.TunnelRequest{Method: "GET", Path: "/"}
	tests := []struct {
		name string
		// refused returns the request under test, after sending whatever
		// the session must accept first.
		refused    func(t *testing.T, srv *Server, ts *httptest.Server, h *overenc.Holder, sessionID string) *overenc.SealedRequest
		wantStatus int
		wantCode   string
		wantReason string
	}{
		{
			name: "plaintext is not a request envelope",
			refused: func(t *testing.T, _ *Server, _ *httptest.Server, h *overenc.Holder, _ string) *overenc.SealedRequest {
				sealed, err := h.SealRequest(mustCBOR(t, 42))
				if err != nil {
					t.Fatal(err)
				}
				return sealed
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   types.ErrorCodeChannelError,
			wantReason: "malformed_request",
		},
		{
			name: "replayed",
			refused: func(t *testing.T, _ *Server, ts *httptest.Server, h *overenc.Holder, sessionID string) *overenc.SealedRequest {
				sealed := sealTunnelRequest(t, h, getRoot)
				if reply, refusal := sendSealed(t, ts.URL, sessionID, sealed); refusal != nil || reply.Status != http.StatusOK {
					t.Fatalf("first copy = %d, refusal %v, want 200", reply.Status, refusal)
				}
				return sealed
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   types.ErrorCodeRequestReplayed,
			wantReason: "request_replayed",
		},
		{
			name: "timestamp a window behind the newest",
			refused: func(t *testing.T, srv *Server, ts *httptest.Server, h *overenc.Holder, sessionID string) *overenc.SealedRequest {
				ahead := time.Now().Add(2 * overenc.ReplayWindowSeconds * time.Second)
				srv.now = func() time.Time { return ahead }
				rawID, err := base64.RawURLEncoding.DecodeString(sessionID)
				if err != nil {
					t.Fatal(err)
				}
				resp := postTunnelBody(t, ts.URL, sessionID, sealedGet(t, rawID, h.RequestSecret(), uint64(ahead.Unix())))
				resp.Body.Close()
				return sealTunnelRequest(t, h, getRoot)
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   types.ErrorCodeRequestExpired,
			wantReason: "request_expired",
		},
		{
			name: "replay window full",
			refused: func(t *testing.T, srv *Server, ts *httptest.Server, h *overenc.Holder, sessionID string) *overenc.SealedRequest {
				srv.mu.Lock()
				srv.sessions[sessionID].replay = overenc.NewReplayWindow(1)
				srv.mu.Unlock()
				if reply, refusal := sendSealed(t, ts.URL, sessionID, sealTunnelRequest(t, h, getRoot)); refusal != nil || reply.Status != http.StatusOK {
					t.Fatalf("first request = %d, refusal %v, want 200", reply.Status, refusal)
				}
				return sealTunnelRequest(t, h, getRoot)
			},
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   types.ErrorCodeTunnelBusy,
			wantReason: "replay_window_full",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, ts, _ := newTestServerWith(t, func(*Server) {})
			holder, sessionID := establishSession(t, ts.URL, testNonce(t))
			sealed := tc.refused(t, srv, ts, holder, sessionID)
			_, refusal := sendSealed(t, ts.URL, sessionID, sealed)
			if refusal == nil || refusal.Status != tc.wantStatus || refusal.Code != tc.wantCode {
				t.Fatalf("refusal = %v, want %d %s", refusal, tc.wantStatus, tc.wantCode)
			}
			want := map[string]float64{refusalSeries("session", tc.wantReason): 1}
			if got := refusalsCounted(t, srv); !maps.Equal(got, want) {
				t.Errorf("refusals counted = %v, want %v", got, want)
			}
		})
	}
}

// TestTunnelRefusesAClockSkewedRequest: a request stamped more than
// MaxClockAheadSeconds ahead of the service clock is refused with that clock,
// leaves the window where it was, and another holder's request at the service
// clock is then accepted.
func TestTunnelRefusesAClockSkewedRequest(t *testing.T) {
	srv, ts, _ := newTestServerWith(t, func(*Server) {})
	start := time.Now().Unix()
	service := time.Unix(start-overenc.MaxClockAheadSeconds-1, 0)
	srv.now = func() time.Time { return service }
	holder, sessionID := establishSession(t, ts.URL, testNonce(t))

	_, refusal := sendSealed(t, ts.URL, sessionID, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}))
	if refusal == nil || refusal.Status != http.StatusBadRequest || refusal.Code != types.ErrorCodeClockSkew || refusal.Time != uint64(service.Unix()) {
		t.Fatalf("refusal = %+v, want 400 %s with time %d", refusal, types.ErrorCodeClockSkew, service.Unix())
	}
	if got, want := refusalsCounted(t, srv), map[string]float64{refusalSeries("session", "clock_skew"): 1}; !maps.Equal(got, want) {
		t.Errorf("refusals counted = %v, want %v", got, want)
	}
	srv.mu.Lock()
	// Behind the window had the refused timestamp raised it.
	err := srv.sessions[sessionID].replay.Check(overenc.RequestID{1}, uint64(start-overenc.ReplayWindowSeconds-5), uint64(service.Unix()))
	srv.mu.Unlock()
	if err != nil {
		t.Fatalf("replay window after the refusal refuses an older request: %v", err)
	}

	srv.now = time.Now
	rawID, err := base64.RawURLEncoding.DecodeString(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	other, err := overenc.NewHolderFromSecret(rawID, holder.RequestSecret())
	if err != nil {
		t.Fatal(err)
	}
	if reply, refusal := sendSealed(t, ts.URL, sessionID, sealTunnelRequest(t, other, types.TunnelRequest{Method: "GET", Path: "/"})); refusal != nil || reply.Status != http.StatusOK {
		t.Fatalf("another holder at the service clock = %d, refusal %v, want 200", reply.Status, refusal)
	}
}

// TestAcceptRefusal: each way acceptRequest refuses becomes its sealed
// refusal.
func TestAcceptRefusal(t *testing.T) {
	const clock = 1_000
	tests := []struct {
		err  error
		want *types.TunnelRefusal
	}{
		{err: nil, want: nil},
		{err: errSessionGone, want: &types.TunnelRefusal{Status: http.StatusUnauthorized, Code: types.ErrorCodeChannelError}},
		{err: overenc.ErrRequestReplayed, want: &types.TunnelRefusal{Status: http.StatusBadRequest, Code: types.ErrorCodeRequestReplayed}},
		{err: fmt.Errorf("x: %w", overenc.ErrRequestExpired), want: &types.TunnelRefusal{Status: http.StatusBadRequest, Code: types.ErrorCodeRequestExpired}},
		{err: fmt.Errorf("x: %w", overenc.ErrClockSkew), want: &types.TunnelRefusal{Status: http.StatusBadRequest, Code: types.ErrorCodeClockSkew, Time: clock}},
		{err: overenc.ErrReplayWindowFull, want: &types.TunnelRefusal{Status: http.StatusServiceUnavailable, Code: types.ErrorCodeTunnelBusy}},
	}
	for _, tc := range tests {
		got := acceptRefusal(tc.err, clock)
		if (got == nil) != (tc.want == nil) || got != nil && !reflect.DeepEqual(*got, *tc.want) {
			t.Errorf("acceptRefusal(%v) = %+v, want %+v", tc.err, got, tc.want)
		}
	}
}

func TestTunnelSealsBackendErrorAs502(t *testing.T) {
	// Forward errors, and the sidecar must seal a 502 back rather than fail
	// the tunnel HTTP exchange.
	ts := newBackendTestServer(t, backendFunc(func(*http.Request, types.TunnelRequest) (routing.TunnelResponse, error) {
		return routing.TunnelResponse{}, errors.New("dial backend: connection refused")
	}))

	nonce := make([]byte, 32)
	rand.Read(nonce)
	holder, sessionID := establishSession(t, ts.URL, nonce)

	resp := tunnel(t, ts.URL, holder, sessionID, types.TunnelRequest{Method: "GET", Path: "/v1/x"})
	if resp.Status != http.StatusBadGateway || string(resp.Body) != "backend error" {
		t.Fatalf("sealed response = %d %q, want 502 \"backend error\"", resp.Status, resp.Body)
	}
}

func TestServingLeafErrors(t *testing.T) {
	dir := t.TempDir()
	notCert := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(notCert, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1, 2, 3}}), 0o600); err != nil {
		t.Fatal(err)
	}
	badDER := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badDER, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		file string
	}{
		{"missing file", filepath.Join(dir, "nope.pem")},
		{"not a certificate PEM", notCert},
		{"garbage certificate DER", badDER},
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	identity := writeTestMeshIdentity(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(Config{
				Routes:               testRoutes(t),
				Evidence:             &capturingProvider{},
				FrontDoorMode:        types.FrontDoorModeACME,
				ServingCertFile:      tc.file,
				MeshIdentityCertFile: identity.certFile,
				MeshIdentityKeyFile:  identity.keyFile,
				MeshIdentityCAFile:   identity.caFile,
				Bindings:             NewBindings(),
			})
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()
			resp, err := http.Get(ts.URL + "/.well-known/c8s/attest-lb?nonce=" + b64url(nonce))
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", resp.StatusCode)
			}
			if e := decodeErr(t, resp); e.Error != types.ErrorCodeBindingUnavailable {
				t.Fatalf("error code = %q", e.Error)
			}
		})
	}
}

func headerValues(fields []types.HeaderField, name string) []string {
	var values []string
	for _, f := range fields {
		if f.Name == name {
			values = append(values, f.Value)
		}
	}
	return values
}
