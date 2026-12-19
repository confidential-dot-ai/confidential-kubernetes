package taattest

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// keyRecord is what a client publishes once it verified a router key.
type keyRecord struct {
	id     string
	keyID  []byte
	ek     []byte
	sender *overenc.KeySender
}

// fetchKeyRecord runs an attest-pq handshake asking for the router key and
// checks the key as a client does: sizes, and the proof over the statement of
// the transcript it recomputes, by the leaf of the bundle.
func fetchKeyRecord(t *testing.T, base string) keyRecord {
	t.Helper()
	ck, err := overenc.GenerateClientKey()
	if err != nil {
		t.Fatal(err)
	}
	nonce := testNonce(t)
	bundle := fetchBundleFor(t, base, types.AttestPQRequest{Nonce: b64url(nonce), XWingEK: b64url(ck.EncapsulationKey()), RouterKey: true})
	record := keyRecordOf(t, bundle)
	if err := verifyKeyProof(bundle, record, bundleTranscript(t, bundle, ck, nonce)); err != nil {
		t.Fatalf("router key proof: %v", err)
	}
	return record
}

func keyRecordOf(t *testing.T, bundle types.AttestationBundle) keyRecord {
	t.Helper()
	if bundle.RouterKey == nil {
		t.Fatal("the bundle carries no router_key")
	}
	keyID, err := base64.RawURLEncoding.DecodeString(bundle.RouterKey.KeyID)
	if err != nil || len(keyID) != overenc.KeyIDBytes {
		t.Fatalf("router_key key_id = %x, %v, want %d bytes", keyID, err, overenc.KeyIDBytes)
	}
	ek, err := base64.RawURLEncoding.DecodeString(bundle.RouterKey.XWingEK)
	if err != nil || len(ek) != overenc.XWingEKBytes {
		t.Fatalf("router_key xwing_ek = %d bytes, %v, want %d", len(ek), err, overenc.XWingEKBytes)
	}
	sender, err := overenc.NewKeySender(keyID, ek)
	if err != nil {
		t.Fatal(err)
	}
	return keyRecord{id: bundle.RouterKey.KeyID, keyID: keyID, ek: ek, sender: sender}
}

// bundleTranscript recomputes the transcript of bundle as its client does,
// committing the router key the bundle carries if any.
func bundleTranscript(t *testing.T, bundle types.AttestationBundle, ck *overenc.ClientKey, nonce []byte) []byte {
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
	if err != nil || len(certs) != 2 {
		t.Fatalf("bundle chain = %d certs, %v, want leaf and CA", len(certs), err)
	}
	routeDigest, err := hex.DecodeString(bundle.RouteDigest)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.RouterKey == nil {
		transcript, err := overenc.IdentityTranscriptHash(bundle.FrontDoorMode, ck.EncapsulationKey(), ct, sessionID, nonce, certs[0].Raw, certs[1].Raw, routeDigest)
		if err != nil {
			t.Fatal(err)
		}
		return transcript
	}
	record := keyRecordOf(t, bundle)
	transcript, err := overenc.RouterKeyTranscriptHash(bundle.FrontDoorMode, ck.EncapsulationKey(), ct, sessionID, nonce, certs[0].Raw, certs[1].Raw, routeDigest, record.keyID, record.ek)
	if err != nil {
		t.Fatal(err)
	}
	return transcript
}

// verifyKeyProof checks the bundle's router key proof over the key statement
// of transcript with the bundle's leaf.
func verifyKeyProof(bundle types.AttestationBundle, record keyRecord, transcript []byte) error {
	certs, err := certutil.ParsePEMCertificates([]byte(bundle.TACertPEM))
	if err != nil {
		return err
	}
	statement, err := overenc.RouterKeyStatement(record.keyID, record.ek, transcript)
	if err != nil {
		return err
	}
	proof, err := base64.RawURLEncoding.DecodeString(bundle.RouterKey.Proof)
	if err != nil {
		return err
	}
	digest := sha512.Sum384(statement)
	if !ecdsa.VerifyASN1(certs[0].PublicKey.(*ecdsa.PublicKey), digest[:], proof) {
		return errors.New("the proof does not verify over the key statement")
	}
	return nil
}

// sealKey seals req to record's key as a sender does.
func sealKey(t *testing.T, record keyRecord, req types.TunnelRequest) *overenc.SealedRequest {
	t.Helper()
	plaintext, err := overenc.EncodeRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := record.sender.SealRequest(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// keySecrets are what an independent sender derives for one key request.
type keySecrets struct {
	sharedSecret, requestSecret, exporter []byte
}

// sealKeyRequestAs seals plaintext to record's key under request ID id at
// timestamp, by the wire contract alone rather than through overenc.
func sealKeyRequestAs(t *testing.T, record keyRecord, id [overenc.RequestIDBytes]byte, timestamp uint64, plaintext []byte) ([]byte, keySecrets) {
	t.Helper()
	ct, ss, err := overenc.Encapsulate(record.ek)
	if err != nil {
		t.Fatal(err)
	}
	derive := func(secret, salt []byte, info string) []byte {
		key, err := hkdf.Key(sha256.New, secret, salt, info, 32)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	salt := append(bytes.Clone(record.keyID), ct...)
	secrets := keySecrets{
		sharedSecret:  ss,
		requestSecret: derive(ss, salt, "c8s-verify/v2/request-key"),
		exporter:      derive(ss, salt, "c8s-verify/v1/exporter"),
	}
	stamped := binary.BigEndian.AppendUint64(bytes.Clone(id[:]), timestamp)
	block, err := aes.NewCipher(derive(secrets.requestSecret, stamped, "c8s-verify/v2/c2s"))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad := append([]byte("c8s-verify/v2/tunnel-request"), record.keyID...)
	aad = append(append(aad, stamped...), 0x01)
	body := append(append(ct, stamped...), aead.Seal(nil, make([]byte, 12), plaintext, aad)...)
	return body, secrets
}

// keyGet is appGet naming digests of both kinds, as a key request must.
func keyGet(route [32]byte, router ...[]byte) types.TunnelRequest {
	return appGet(func(r *types.TunnelRequest) {
		r.ExpectRoute = [][]byte{route[:]}
		r.ExpectRouter = router
	})
}

// stampDigest is the router digest of namedLeaf's stamp.
var stampDigest = bytes.Repeat([]byte{0x42}, 32)

func (s *Server) keyReplayLen() int {
	s.routerKey.mu.Lock()
	defer s.routerKey.mu.Unlock()
	return s.routerKey.replay.Len()
}

// TestAttestPQRouterKey: router_key accepts true and false, absent meaning
// false, and the bundle carries the key exactly when asked, signed over the
// statement of that handshake's transcript and no other's. Any other value
// is refused before any key work.
func TestAttestPQRouterKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// value is the member's JSON value; empty leaves the member out.
		value      string
		wantStatus int
		wantKey    bool
	}{
		{name: "absent", wantStatus: http.StatusOK},
		{name: "false", value: "false", wantStatus: http.StatusOK},
		{name: "true", value: "true", wantStatus: http.StatusOK, wantKey: true},
		{name: "null", value: "null", wantStatus: http.StatusBadRequest},
		{name: "string", value: `"true"`, wantStatus: http.StatusBadRequest},
		{name: "one", value: "1", wantStatus: http.StatusBadRequest},
		{name: "zero", value: "0", wantStatus: http.StatusBadRequest},
		{name: "array", value: "[]", wantStatus: http.StatusBadRequest},
		{name: "object", value: "{}", wantStatus: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, ts, evidence := newMeteredTestServer(t)
			ck, err := overenc.GenerateClientKey()
			if err != nil {
				t.Fatal(err)
			}
			nonce := testNonce(t)
			body := `{"nonce":"` + b64url(nonce) + `","xwing_ek":"` + b64url(ck.EncapsulationKey()) + `"`
			if tt.value != "" {
				body += `,"router_key":` + tt.value
			}
			resp := postAttestPQ(t, ts.URL, []byte(body+"}"))
			if tt.wantStatus != http.StatusOK {
				requireUnsealed(t, "attest-pq with router_key "+tt.value, resp, tt.wantStatus, types.ErrorCodeInvalidRequest)
				srv.mu.Lock()
				defer srv.mu.Unlock()
				if calls := evidence.calls.Load(); calls != 0 || len(srv.sessions) != 0 {
					t.Fatalf("a refused handshake took %d evidence calls and left %d sessions, want none", calls, len(srv.sessions))
				}
				return
			}
			defer resp.Body.Close()
			var bundle types.AttestationBundle
			if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("attest-pq = HTTP %d, %v, want 200 and a bundle", resp.StatusCode, err)
			}
			if srv.storedSession(bundle.SessionID) == nil {
				t.Fatal("the handshake admitted no session")
			}
			if !tt.wantKey {
				if bundle.RouterKey != nil {
					t.Fatalf("bundle router_key = %+v, want none", bundle.RouterKey)
				}
				return
			}
			record := keyRecordOf(t, bundle)
			if record.id != srv.routerKey.id {
				t.Fatalf("bundle key_id = %s, want the replica's %s", record.id, srv.routerKey.id)
			}
			if err := verifyKeyProof(bundle, record, bundleTranscript(t, bundle, ck, nonce)); err != nil {
				t.Fatalf("proof over this handshake's statement: %v", err)
			}
			other := fetchBundleFor(t, ts.URL, types.AttestPQRequest{Nonce: b64url(nonce), XWingEK: b64url(ck.EncapsulationKey()), RouterKey: true})
			if err := verifyKeyProof(bundle, record, bundleTranscript(t, other, ck, nonce)); err == nil {
				t.Fatal("the proof verifies over another handshake's statement")
			}
		})
	}
}

// TestRouterKeyInReportData: the report data of a handshake that asks for the
// router key commits the key the bundle carries, and the identity proof is
// over that report data. A bundle carrying another key ID or key recomputes
// to other report data; a handshake that does not ask keeps the plain
// transcript.
func TestRouterKeyInReportData(t *testing.T) {
	identity := writeTestMeshIdentity(t)
	provider := &capturingProvider{}
	ts := httptest.NewServer(NewServer(Config{
		Routes:               testRoutes(t),
		Evidence:             provider,
		FrontDoorMode:        types.FrontDoorModeTA,
		MeshIdentityCertFile: identity.certFile,
		MeshIdentityKeyFile:  identity.keyFile,
		MeshIdentityCAFile:   identity.caFile,
		Bindings:             NewBindings(),
	}).Handler())
	defer ts.Close()
	ck, err := overenc.GenerateClientKey()
	if err != nil {
		t.Fatal(err)
	}
	nonce := testNonce(t)

	plain := fetchBundle(t, ts.URL, ck, nonce)
	if want := bundleTranscript(t, plain, ck, nonce); !bytes.Equal(provider.lastReportData, want) {
		t.Fatalf("plain handshake report_data = %x, want the identity transcript %x", provider.lastReportData, want)
	}

	bundle := fetchBundleFor(t, ts.URL, types.AttestPQRequest{Nonce: b64url(nonce), XWingEK: b64url(ck.EncapsulationKey()), RouterKey: true})
	reportData := provider.lastReportData
	if want := bundleTranscript(t, bundle, ck, nonce); !bytes.Equal(reportData, want) {
		t.Fatalf("router-key handshake report_data = %x, want the router key transcript %x", reportData, want)
	}
	withoutKey := bundle
	withoutKey.RouterKey = nil
	if bytes.Equal(reportData, bundleTranscript(t, withoutKey, ck, nonce)) {
		t.Fatal("router-key handshake report_data is the plain identity transcript")
	}
	signature, err := base64.RawURLEncoding.DecodeString(bundle.IdentityProof.Signature)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384(reportData)
	if !ecdsa.VerifyASN1(&identity.key.PublicKey, digest[:], signature) {
		t.Fatal("the identity proof does not verify over the router-key report data")
	}
	if err := verifyKeyProof(bundle, keyRecordOf(t, bundle), reportData); err != nil {
		t.Fatalf("router key proof over the report data: %v", err)
	}

	otherKey, err := overenc.GenerateRouterKey(bytes.Repeat([]byte{0x07}, overenc.KeyIDBytes))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		swap func(*types.RouterKey)
	}{
		{name: "another key ID", swap: func(k *types.RouterKey) { k.KeyID = b64url(otherKey.ID()) }},
		{name: "another key", swap: func(k *types.RouterKey) { k.XWingEK = b64url(otherKey.EncapsulationKey()) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			swapped := bundle
			key := *bundle.RouterKey
			tt.swap(&key)
			swapped.RouterKey = &key
			if bytes.Equal(bundleTranscript(t, swapped, ck, nonce), reportData) {
				t.Fatal("a bundle with a swapped router key recomputes to the attested report_data")
			}
		})
	}
}

// TestKeyRequestIsRouted: a key request naming the applied digests is routed
// and its streamed response opens; the same sealed bytes again are a replay,
// and another sender's request under a copied request ID is accepted.
func TestKeyRequestIsRouted(t *testing.T) {
	rs := newRoutedServer(t)
	rs.apply(t, 1, time.Hour)
	record := fetchKeyRecord(t, rs.ts.URL)
	route := rs.state.Current().Signed.Digest()

	stream := keyGet(route, stampDigest)
	stream.Path = "/forever"
	sealed := sealKey(t, record, stream)
	resp := postTunnelBody(t, rs.ts.URL, record.id, sealed.Body)
	head, body, err := sealed.OpenResponse(resp.Body)
	if err != nil || head.Status != http.StatusOK {
		t.Fatalf("streamed key response = %d, %v, want 200", head.Status, err)
	}
	event := make([]byte, len("data: tick\n\n"))
	for range 2 {
		if _, err := io.ReadFull(body, event); err != nil || string(event) != "data: tick\n\n" {
			t.Fatalf("read the stream = %q, %v", event, err)
		}
	}
	resp.Body.Close()
	<-rs.foreverEnded

	routed := sealKey(t, record, keyGet(route, stampDigest))
	if reply, refusal := sendSealed(t, rs.ts.URL, record.id, routed); refusal != nil || reply.Status != http.StatusOK {
		t.Fatalf("key request = %d, refusal %v, want 200", reply.Status, refusal)
	}
	<-rs.lastHost
	rs.requireRefused(t, record.id, "the same sealed bytes again", routed, types.ErrorCodeRequestReplayed)

	plaintext, err := overenc.EncodeRequest(keyGet(route, stampDigest))
	if err != nil {
		t.Fatal(err)
	}
	copied := [overenc.RequestIDBytes]byte(routed.Body[overenc.XWingCTBytes:])
	body2, _ := sealKeyRequestAs(t, record, copied, uint64(time.Now().Unix()), plaintext)
	resp = postTunnelBody(t, rs.ts.URL, record.id, body2)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("another sender's request under a copied request ID = HTTP %d, want 200", resp.StatusCode)
	}
	if host := <-rs.lastHost; host != "app.example" {
		t.Fatalf("backend saw host %q, want app.example", host)
	}
}

// TestKeyRequestBackendGetsItsExporter: the backend gets the exporter of the
// request's own encapsulation, never one the sender set, and no secret of the
// request reaches the log.
func TestKeyRequestBackendGetsItsExporter(t *testing.T) {
	var logs bytes.Buffer
	exporters := make(chan string, 4)
	srv, ts, _ := newTestServerWith(t, func(srv *Server) {
		srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	srv.routes = testRouter{State: testRoutes(t).State, backendFunc: func(_ *http.Request, req types.TunnelRequest) (routing.TunnelResponse, error) {
		for _, f := range req.Headers {
			if f.Name == routing.ExporterHeader {
				exporters <- f.Value
			}
		}
		return respond(http.StatusOK, "ok"), nil
	}}
	record := keyRecord{id: srv.routerKey.id, keyID: srv.routerKey.key.ID(), ek: srv.routerKey.key.EncapsulationKey()}
	req := keyGet([32]byte{}, nil)
	req.ExpectRouter = [][]byte{{}}
	req.Headers = append(req.Headers, types.HeaderField{Name: routing.ExporterHeader, Value: "forged"})
	req.Body = []byte("tenant plaintext")
	plaintext, err := overenc.EncodeRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	body, secrets := sealKeyRequestAs(t, record, [overenc.RequestIDBytes]byte{1}, uint64(time.Now().Unix()), plaintext)
	resp := postTunnelBody(t, ts.URL, record.id, body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("key request = HTTP %d, want 200", resp.StatusCode)
	}
	if got := <-exporters; got != b64url(secrets.exporter) || len(exporters) != 0 {
		t.Fatalf("backend exporter = %q and %d more, want only %q", got, len(exporters), b64url(secrets.exporter))
	}
	// Failures log too: a replay, and a body that does not authenticate.
	postTunnelBody(t, ts.URL, record.id, body).Body.Close()
	postTunnelBody(t, ts.URL, record.id, body[:len(body)-1]).Body.Close()

	for name, secret := range map[string][]byte{
		"shared secret":  secrets.sharedSecret,
		"request secret": secrets.requestSecret,
		"exporter":       secrets.exporter,
		"plaintext":      req.Body,
	} {
		for _, encoded := range []string{b64url(secret), base64.StdEncoding.EncodeToString(secret), hex.EncodeToString(secret), string(secret)} {
			if strings.Contains(logs.String(), encoded) {
				t.Errorf("the %s reached the log", name)
			}
		}
	}
}

// TestKeyRequestRefusals: what a key request is refused with, sealed after it
// authenticates and unsealed before, and that a refusal before acceptance
// records nothing.
func TestKeyRequestRefusals(t *testing.T) {
	rs := newRoutedServer(t)
	rs.apply(t, 1, time.Hour)
	record := fetchKeyRecord(t, rs.ts.URL)
	route := rs.state.Current().Signed.Digest()

	t.Run("a missing expect member", func(t *testing.T) {
		for name, expect := range map[string]func(*types.TunnelRequest){
			"expect_route":  func(r *types.TunnelRequest) { r.ExpectRoute = nil },
			"expect_router": func(r *types.TunnelRequest) { r.ExpectRouter = nil },
		} {
			req := keyGet(route, stampDigest)
			expect(&req)
			kept := rs.srv.keyReplayLen()
			sealed := sealKey(t, record, req)
			for range 2 { // recorded nothing, so the copy is refused alike
				refusal := rs.requireRefused(t, record.id, "a key request without "+name, sealed, types.ErrorCodeChannelError)
				if refusal.Status != http.StatusBadRequest {
					t.Fatalf("refusal status = %d, want 400", refusal.Status)
				}
			}
			if got := rs.srv.keyReplayLen(); got != kept {
				t.Fatalf("replay IDs after a key request without %s = %d, want %d", name, got, kept)
			}
		}
	})

	t.Run("bodies that do not authenticate", func(t *testing.T) {
		sealed := sealKey(t, record, keyGet(route, stampDigest))
		wrongCT := bytes.Clone(sealed.Body)
		wrongCT[0] ^= 1
		kept := rs.srv.keyReplayLen()
		for name, body := range map[string][]byte{
			"a wrong ciphertext":      wrongCT,
			"a truncated body":        sealed.Body[:len(sealed.Body)-1],
			"a body short of a frame": sealed.Body[:overenc.XWingCTBytes+overenc.RequestIDBytes+8+15],
		} {
			requireUnsealed(t, name, postTunnelBody(t, rs.ts.URL, record.id, body), http.StatusBadRequest, types.ErrorCodeChannelError)
		}
		if got := rs.srv.keyReplayLen(); got != kept {
			t.Fatalf("replay IDs after bodies that do not authenticate = %d, want %d", got, kept)
		}
		if reply, refusal := sendSealed(t, rs.ts.URL, record.id, sealed); refusal != nil || reply.Status != http.StatusOK {
			t.Fatalf("the intact request after them = %d, refusal %v, want 200", reply.Status, refusal)
		}
		<-rs.lastHost
	})

	t.Run("an unknown ID with this replica's tag", func(t *testing.T) {
		id := append(rs.srv.tag[:], bytes.Repeat([]byte{0x77}, overenc.SessionIDBytes-replicaTagBytes)...)
		requireUnsealed(t, "an unknown ID", postTunnelBody(t, rs.ts.URL, b64url(id), sealKey(t, record, keyGet(route, stampDigest)).Body), http.StatusUnauthorized, types.ErrorCodeChannelError)
	})

	t.Run("a body over the record bound", func(t *testing.T) {
		req := tunnelRequest(record.id, strings.NewReader("record"))
		req.ContentLength = tunnelBodyLimit + 1
		w := httptest.NewRecorder()
		rs.srv.handleTunnel(w, req)
		if w.Code != http.StatusRequestEntityTooLarge || refusalCode(t, w) != types.ErrorCodeChannelError {
			t.Fatalf("an oversized body = %d %q, want 413 %q", w.Code, refusalCode(t, w), types.ErrorCodeChannelError)
		}
	})
}

// TestKeyRequestTimestamps: on a key that has accepted nothing, so that no
// newer accepted timestamp refuses it, a request the replay window or more
// behind the key's clock is request_expired, also when the wall clock was set
// back to the sealing time, and one beyond the clock lead is clock_skew.
// Neither is recorded.
func TestKeyRequestTimestamps(t *testing.T) {
	t.Parallel()
	const margin = 5 * time.Second
	tests := []struct {
		name    string
		elapsed time.Duration // monotonic time on the router, after sealing
		wall    time.Duration // move of the router's wall clock, after sealing
		code    string
	}{
		{"the window behind the router's clock", overenc.ReplayWindowSeconds*time.Second + margin, overenc.ReplayWindowSeconds*time.Second + margin, types.ErrorCodeRequestExpired},
		{"the window elapsed, the wall clock set back", overenc.ReplayWindowSeconds*time.Second + margin, 0, types.ErrorCodeRequestExpired},
		{"beyond the clock lead", -(overenc.MaxClockAheadSeconds*time.Second + margin), -(overenc.MaxClockAheadSeconds*time.Second + margin), types.ErrorCodeClockSkew},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := newRoutedServer(t)
			rs.apply(t, 1, time.Hour)
			record := fetchKeyRecord(t, rs.ts.URL)
			sealed := sealKey(t, record, keyGet(rs.state.Current().Signed.Digest(), stampDigest))
			moved := time.Now().Add(tt.wall)
			rs.srv.now = func() time.Time { return moved }
			since := rs.srv.routerKey.since
			rs.srv.routerKey.since = func() time.Duration { return since() + tt.elapsed }
			rs.requireRefused(t, record.id, tt.name, sealed, tt.code)
			if kept := rs.srv.keyReplayLen(); kept != 0 {
				t.Fatalf("replay IDs after %s = %d, want 0", tt.name, kept)
			}
		})
	}
}

// TestKeyRequestHoldsToTheDigestsItNames: a key request is routed only under
// the digests it names. A route change and a router digest change each refuse
// it sealed, end nothing, and a request naming the new digest is routed, over
// a connection the renewed leaf established. An unreadable credential is the
// sealed 502.
func TestKeyRequestHoldsToTheDigestsItNames(t *testing.T) {
	rs := newRoutedServer(t)
	rs.apply(t, 1, time.Hour)
	record := fetchKeyRecord(t, rs.ts.URL)
	old := rs.state.Current().Signed.Digest()

	rs.apply(t, 2, time.Hour)
	refusal := rs.requireRefused(t, record.id, "naming the previous route digest", sealKey(t, record, keyGet(old, stampDigest)), types.ErrorCodeRouteDigestChanged)
	next := rs.state.Current().Signed.Digest()
	if refusal.Status != http.StatusServiceUnavailable || !bytes.Equal(refusal.RouteDigest, next[:]) {
		t.Fatalf("refusal = %d with route_digest %x, want 503 with the applied %x", refusal.Status, refusal.RouteDigest, next)
	}
	routeOnly := sealKey(t, record, keyGet(next, stampDigest))
	if reply, refusal := sendSealed(t, rs.ts.URL, record.id, routeOnly); refusal != nil || reply.Status != http.StatusOK {
		t.Fatalf("naming the applied route digest = %d, refusal %v, want 200", reply.Status, refusal)
	}
	<-rs.lastHost

	renewed := namedLeafUnder(t, rs.ca, "", nil)
	publishLeaf(t, rs.meshDir, renewed, rs.ca)
	refusal = rs.requireRefused(t, record.id, "naming the previous router digest", sealKey(t, record, keyGet(next, stampDigest)), types.ErrorCodeRouterDigestChanged)
	certs, err := certutil.ParsePEMCertificates([]byte(refusal.TACertPEM))
	if err != nil || len(certs) != 2 || !bytes.Equal(certs[0].Raw, renewed.Certificate[0]) {
		t.Fatalf("refusal ta_cert_pem = %d certificates, %v, want the renewed leaf and its CA", len(certs), err)
	}
	if reply, refusal := sendSealed(t, rs.ts.URL, record.id, sealKey(t, record, keyGet(next, []byte{}))); refusal != nil || reply.Status != http.StatusOK {
		t.Fatalf("naming the renewed router digest = %d, refusal %v, want 200", reply.Status, refusal)
	}
	<-rs.lastHost
	if peer := rs.lastPeer.Load(); peer == nil || !bytes.Equal(peer.Raw, renewed.Certificate[0]) {
		t.Fatal("the request naming the renewed digest rode a connection the renewed leaf did not establish")
	}

	pointer := filepath.Join(rs.meshDir, "current")
	if err := os.Remove(pointer); err != nil {
		t.Fatal(err)
	}
	if reply, refusal := sendSealed(t, rs.ts.URL, record.id, sealKey(t, record, keyGet(next, []byte{}))); refusal != nil || reply.Status != http.StatusBadGateway {
		t.Fatalf("with the credential unreadable = %d, refusal %v, want the sealed 502", reply.Status, refusal)
	}
	if len(rs.lastHost) != 0 {
		t.Fatal("a request with the credential unreadable reached the backend")
	}
	if got, want := refusalsCounted(t, rs.srv), map[string]float64{refusalSeries("router_key", "binding_changed"): 2}; !maps.Equal(got, want) {
		t.Errorf("refusals counted = %v, want %v", got, want)
	}
}

// TestKeyRequestNeedsFreshRoutes: with no manifest applied, or a stale one, a
// key request gets the unsealed refusal a handshake gets.
func TestKeyRequestNeedsFreshRoutes(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*testing.T, *routedServer)
		want  string
	}{
		{"none applied", func(*testing.T, *routedServer) {}, types.ErrorCodeRoutesUnavailable},
		{"stale", func(t *testing.T, rs *routedServer) {
			rs.apply(t, 1, time.Minute)
			rs.clock.Advance(2 * time.Minute)
		}, types.ErrorCodeRoutesStale},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := newRoutedServer(t)
			tt.setup(t, rs)
			if pq, _ := rs.handshakeCodes(t); pq != tt.want {
				t.Fatalf("handshake = %q, want %q", pq, tt.want)
			}
			resp := postTunnelBody(t, rs.ts.URL, rs.srv.routerKey.id, make([]byte, 2048))
			requireUnsealed(t, "a key request", resp, http.StatusServiceUnavailable, tt.want)
		})
	}
}

// TestKeyRequestRequiresExpectedWorkloadStamp: when --expected-workload is set,
// an already-issued router key stops routing if the mesh leaf renews unstamped
// or stamped for a different workload, and resumes once a matching stamped leaf
// is published.
func TestKeyRequestRequiresExpectedWorkloadStamp(t *testing.T) {
	rs := newRoutedServer(t)
	rs.srv.cfg.ExpectedWorkload = "c8s-router"
	publishLeaf(t, rs.meshDir, namedLeafUnder(t, rs.ca, "c8s-router", stampDigest), rs.ca)
	rs.apply(t, 1, time.Hour)
	record := fetchKeyRecord(t, rs.ts.URL)
	route := rs.state.Current().Signed.Digest()

	if reply, refusal := sendSealed(t, rs.ts.URL, record.id, sealKey(t, record, keyGet(route, stampDigest))); refusal != nil || reply.Status != http.StatusOK {
		t.Fatalf("with matching stamp = %d, refusal %v, want 200", reply.Status, refusal)
	}
	<-rs.lastHost

	for _, tc := range []struct {
		name string
		leaf tls.Certificate
	}{
		{"unstamped", namedLeafUnder(t, rs.ca, "", nil)},
		{"other workload", namedLeafUnder(t, rs.ca, "other-workload", stampDigest)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publishLeaf(t, rs.meshDir, tc.leaf, rs.ca)
			resp := postTunnelBody(t, rs.ts.URL, record.id, sealKey(t, record, keyGet(route, nil)).Body)
			requireUnsealed(t, "key request under "+tc.name+" leaf", resp, http.StatusServiceUnavailable, types.ErrorCodeBindingUnavailable)
			if len(rs.lastHost) != 0 {
				t.Fatalf("key request under %s leaf reached backend", tc.name)
			}
		})
	}
	if got := refusalsCounted(t, rs.srv)[refusalSeries("router_key", "binding_unavailable")]; got != 2 {
		t.Errorf("router_key binding_unavailable refusals = %v, want 2", got)
	}

	publishLeaf(t, rs.meshDir, namedLeafUnder(t, rs.ca, "c8s-router", stampDigest), rs.ca)
	if reply, refusal := sendSealed(t, rs.ts.URL, record.id, sealKey(t, record, keyGet(route, stampDigest))); refusal != nil || reply.Status != http.StatusOK {
		t.Fatalf("after restoring matching stamp = %d, refusal %v, want 200", reply.Status, refusal)
	}
	<-rs.lastHost
}

// TestKeyRequestBesideASession: a session and the router key serve requests
// side by side, and a holder's request sent under the key ID does not open.
func TestKeyRequestBesideASession(t *testing.T) {
	rs := newRoutedServer(t)
	rs.apply(t, 1, time.Hour)
	record := fetchKeyRecord(t, rs.ts.URL)
	holder, sessionID := establishSession(t, rs.ts.URL, testNonce(t))
	route := rs.state.Current().Signed.Digest()
	for range 2 {
		rs.requireRouted(t, holder, sessionID, "a session's request", appGet(nil))
		if reply, refusal := sendSealed(t, rs.ts.URL, record.id, sealKey(t, record, keyGet(route, stampDigest))); refusal != nil || reply.Status != http.StatusOK {
			t.Fatalf("a key request = %d, refusal %v, want 200", reply.Status, refusal)
		}
		<-rs.lastHost
	}
	requireUnsealed(t, "a session's request under the key ID", postTunnelBody(t, rs.ts.URL, record.id, sealedRecord(t, holder, appGet(nil))), http.StatusBadRequest, types.ErrorCodeChannelError)
	requireUnsealed(t, "a key request under the session ID", postTunnelBody(t, rs.ts.URL, sessionID, sealKey(t, record, keyGet(route, stampDigest)).Body), http.StatusBadRequest, types.ErrorCodeChannelError)
}

// TestKeyRequestIsRelayedToItsOwner: a key request sent to another replica
// reaches the replica that holds the key, whose replay state then refuses
// the copy sent to it directly.
func TestKeyRequestIsRelayedToItsOwner(t *testing.T) {
	n := newRelayNet()
	served := make(chan string, 4)
	owner := newReplica(t, n, "10.0.0.1", func(_ *http.Request, req types.TunnelRequest) (routing.TunnelResponse, error) {
		served <- req.Path
		return respond(http.StatusOK, "owner"), nil
	})
	other := newReplica(t, n, "10.0.0.2", noBackend(t))
	other.awaitRefresh(t)
	record := fetchKeyRecord(t, owner.public.URL)
	req := keyGet([32]byte{}, []byte{})
	sealed := sealKey(t, record, req)

	resp := postAs(context.Background(), t, other.public.URL, record.id, sealed.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("relayed key request = HTTP %d, want 200", resp.StatusCode)
	}
	head, body, err := sealed.OpenResponse(resp.Body)
	if err != nil || head.Status != http.StatusOK {
		t.Fatalf("relayed key response = %d, %v, want 200", head.Status, err)
	}
	if all, err := io.ReadAll(body); err != nil || string(all) != "owner" {
		t.Fatalf("relayed key response body = %q, %v, want owner", all, err)
	}
	if path := <-served; path != "/" || owner.relayed.Load() != 1 {
		t.Fatalf("owner served %q after %d relayed requests, want / after 1", path, owner.relayed.Load())
	}
	resp = postAs(context.Background(), t, owner.public.URL, record.id, sealed.Body)
	if _, _, err := sealed.OpenResponse(resp.Body); !isRefusal(err, types.ErrorCodeRequestReplayed) {
		t.Fatalf("the copy sent to the owner = %v, want %s", err, types.ErrorCodeRequestReplayed)
	}
}

// TestKeyRequestsDrawOnTheirClientsRateAlone: a key request belongs to no
// session, so the key's owner charges a client's key requests, direct or
// relayed, authenticated or not, to that client's bucket in the client limiter
// and never to the session limiter; another client keeps its own bucket.
func TestKeyRequestsDrawOnTheirClientsRateAlone(t *testing.T) {
	const burst = 3
	n := newRelayNet()
	owner := newTunedReplica(t, n, "192.0.2.1", func(*http.Request, types.TunnelRequest) (routing.TunnelResponse, error) {
		return respond(http.StatusOK, "owner"), nil
	}, func(s *Server) {
		s.clientLimiter = newLimiter(rate.Every(time.Hour), burst, 16)
		s.sessionLimiter = newLimiter(rate.Every(time.Hour), 0, 16) // refuses every charge
	})
	other := newReplica(t, n, "192.0.2.2", noBackend(t))
	other.awaitRefresh(t)
	record := fetchKeyRecord(t, owner.public.URL)
	bases := []struct{ name, url string }{{"direct", owner.public.URL}, {"relayed", other.public.URL}}
	for _, base := range bases {
		sealed := sealKey(t, record, keyGet([32]byte{}, []byte{}))
		resp := postAs(context.Background(), t, base.url, record.id, sealed.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s key request = HTTP %d, want 200", base.name, resp.StatusCode)
		}
		if head, _, err := sealed.OpenResponse(resp.Body); err != nil || head.Status != http.StatusOK {
			t.Fatalf("%s key response = %d, %v, want 200", base.name, head.Status, err)
		}
	}
	junk := func(client string, i int) int {
		return postFrom(context.Background(), t, bases[i%len(bases)].url, record.id, client, []byte("not a key request")).StatusCode
	}
	if code := junk(tunnelClientIP, 0); code != http.StatusBadRequest {
		t.Fatalf("the last key request of the client's burst of %d = HTTP %d, want 400", burst, code)
	}
	for i, base := range bases {
		if code := junk(tunnelClientIP, i); code != http.StatusTooManyRequests {
			t.Fatalf("%s key request past the client's burst = HTTP %d, want 429", base.name, code)
		}
		if code := junk("198.51.100.9", i); code != http.StatusBadRequest {
			t.Fatalf("%s key request from another client = HTTP %d, want 400", base.name, code)
		}
	}
}

func isRefusal(err error, code string) bool {
	var refusal *overenc.RefusalError
	return errors.As(err, &refusal) && refusal.Code == code
}

// TestSessionIDNeverEqualsTheKeyID: a session ID drawn equal to the key ID is
// drawn again.
func TestSessionIDNeverEqualsTheKeyID(t *testing.T) {
	t.Parallel()
	srv, _, _ := newMeteredTestServer(t)
	keyID := srv.routerKey.key.ID()
	if !bytes.Equal(keyID[:replicaTagBytes], srv.tag[:]) {
		t.Fatalf("key ID %x does not start with the replica tag %x", keyID, srv.tag)
	}
	next := bytes.Repeat([]byte{0x55}, overenc.SessionIDBytes-replicaTagBytes)
	srv.random = bytes.NewReader(append(bytes.Clone(keyID[replicaTagBytes:]), next...))
	if got := srv.newSessionID(); bytes.Equal(got, keyID) || !bytes.Equal(got[replicaTagBytes:], next) {
		t.Fatalf("newSessionID() = %x, want the tag and %x, not the key ID %x", got, next, keyID)
	}
}

// TestRouterKeyErasedOnStop: once Serve returns, the key is erased and a key
// request is answered as for a key nobody holds.
func TestRouterKeyErasedOnStop(t *testing.T) {
	srv, ts, _ := newMeteredTestServer(t)
	record := keyRecord{id: srv.routerKey.id, keyID: srv.routerKey.key.ID(), ek: srv.routerKey.key.EncapsulationKey()}
	plaintext, err := overenc.EncodeRequest(keyGet([32]byte{}, []byte{}))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := sealKeyRequestAs(t, record, [overenc.RequestIDBytes]byte{1}, uint64(time.Now().Unix()), plaintext)
	if _, err := srv.routerKey.key.OpenRequest(body); err != nil {
		t.Fatalf("OpenRequest before stop = %v, want nil", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, &http.Server{Addr: "127.0.0.1:0", Handler: srv.Handler()}) }()
	cancel()
	if err := <-served; err != nil {
		t.Fatalf("Serve returned %v", err)
	}
	if _, err := srv.routerKey.key.OpenRequest(body); !errors.Is(err, overenc.ErrAuthenticationFailed) {
		t.Fatalf("OpenRequest after stop = %v, want %v", err, overenc.ErrAuthenticationFailed)
	}
	requireUnsealed(t, "a key request after stop", postTunnelBody(t, ts.URL, record.id, body), http.StatusUnauthorized, types.ErrorCodeChannelError)
}

// TestKeyReplayBound: one client at its configured rate, stamping each request
// to keep every ID it adds for as long as the rules allow, fills
// 1/keyWindowClients of the router key's window, which is capped however
// generous the client limits are; and a full window refuses sealed with
// tunnel_busy and records nothing.
func TestKeyReplayBound(t *testing.T) {
	const limit, burst = 10, 5
	window := NewServer(Config{ClientRate: limit, ClientBurst: burst}).routerKey.replay
	newest := uint64(overenc.MaxClockAheadSeconds + overenc.ReplayWindowSeconds - 1) // the first ID stays while high is at most this
	added := 0
	var id overenc.RequestID
	// The clock floor admits newest until the clock leads it by a window.
	for second := uint64(0); second < newest+overenc.ReplayWindowSeconds; second++ {
		requests := limit
		if second == 0 {
			requests += burst
		}
		for range requests {
			binary.BigEndian.PutUint64(id[:], uint64(added))
			if err := window.Accept(id, min(second+overenc.MaxClockAheadSeconds, newest), second); err != nil {
				t.Fatalf("Accept(request %d at clock %d) = %v, want nil", added, second, err)
			}
			added++
		}
	}
	perClient := int(keyReplayIDsPerClient(limit, burst))
	if window.Len() != added || added != int(newest+overenc.ReplayWindowSeconds)*limit+burst ||
		added > perClient || keyReplayWindowIDs(limit, burst) != keyWindowClients*perClient {
		t.Fatalf("one client kept %d of %d IDs added; per-client bound %d, window bound %d", window.Len(), added, perClient, keyReplayWindowIDs(limit, burst))
	}
	for ; added < keyWindowClients*perClient; added++ {
		binary.BigEndian.PutUint64(id[:], uint64(added))
		if err := window.Accept(id, newest, newest); err != nil {
			t.Fatalf("Accept(request %d of %d clients) = %v, want nil", added, keyWindowClients, err)
		}
	}
	binary.BigEndian.PutUint64(id[:], uint64(added))
	if err := window.Accept(id, newest, newest); !errors.Is(err, overenc.ErrReplayWindowFull) {
		t.Fatalf("Accept(past %d clients) = %v, want %v", keyWindowClients, err, overenc.ErrReplayWindowFull)
	}
	for _, tc := range []struct {
		limit rate.Limit
		burst int
	}{{defaultClientRate, defaultClientBurst}, {rate.Inf, 1}, {math.MaxFloat64, math.MaxInt}} {
		if got := keyReplayWindowIDs(tc.limit, tc.burst); got != maxKeyReplayIDs {
			t.Errorf("keyReplayWindowIDs(%v, %d) = %d, want the cap %d", tc.limit, tc.burst, got, maxKeyReplayIDs)
		}
	}

	rs := newRoutedServer(t)
	rs.apply(t, 1, time.Hour)
	record := fetchKeyRecord(t, rs.ts.URL)
	rs.srv.routerKey.replay = overenc.NewKeyReplayWindow(1)
	route := rs.state.Current().Signed.Digest()
	if reply, refusal := sendSealed(t, rs.ts.URL, record.id, sealKey(t, record, keyGet(route, stampDigest))); refusal != nil || reply.Status != http.StatusOK {
		t.Fatalf("the first key request = %d, refusal %v, want 200", reply.Status, refusal)
	}
	<-rs.lastHost
	refused := sealKey(t, record, keyGet(route, stampDigest))
	refusal := rs.requireRefused(t, record.id, "a key request beyond the bound", refused, types.ErrorCodeTunnelBusy)
	if refusal.Status != http.StatusServiceUnavailable || rs.srv.keyReplayLen() != 1 {
		t.Fatalf("refusal status %d with %d IDs kept, want 503 with 1", refusal.Status, rs.srv.keyReplayLen())
	}
}
