package overenc

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"filippo.io/mlkem768/xwing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const routerKeyVectorsPath = "testdata/router_key_vectors.json"

func testRouterKey(t *testing.T) *RouterKey {
	t.Helper()
	key, err := GenerateRouterKey(counting(0x10, KeyIDBytes))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testKeySender(t *testing.T, key *RouterKey) *KeySender {
	t.Helper()
	sender, err := NewKeySender(key.ID(), key.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	return sender
}

// keyRequestPlaintext is a request naming the digests a key request must.
func keyRequestPlaintext(t *testing.T, expect func(*types.TunnelRequest)) []byte {
	t.Helper()
	req := types.TunnelRequest{
		Method:       "GET",
		Path:         "/v1/models",
		Headers:      []types.HeaderField{{Name: "Host", Value: "app.example"}},
		ExpectRoute:  [][]byte{counting(0xb0, routeDigestBytes)},
		ExpectRouter: [][]byte{counting(0xd0, 32)},
	}
	if expect != nil {
		expect(&req)
	}
	plaintext, err := EncodeRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	return plaintext
}

func TestKeyRequestRoundTrip(t *testing.T) {
	key := testRouterKey(t)
	plaintext := keyRequestPlaintext(t, nil)
	sealed, err := testKeySender(t, key).SealRequest(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	req, err := key.OpenRequest(sealed.Body)
	if err != nil {
		t.Fatalf("OpenRequest(sealed) = %v, want nil", err)
	}
	if !bytes.Equal(req.Plaintext, plaintext) || req.ID != sealed.id || req.Timestamp != sealed.timestamp {
		t.Fatalf("OpenRequest(sealed) = %x, id %x at %d, want %x, id %x at %d", req.Plaintext, req.ID, req.Timestamp, plaintext, sealed.id, sealed.timestamp)
	}
	if _, err := DecodeKeyRequest(req.Plaintext); err != nil {
		t.Fatalf("DecodeKeyRequest(sealed) = %v, want nil", err)
	}
	if len(req.Session.Exporter()) != ExporterBytes {
		t.Fatalf("exporter is %d bytes, want %d", len(req.Session.Exporter()), ExporterBytes)
	}
	head := types.TunnelResponseHead{Status: 200}
	var wire bytes.Buffer
	rw, err := req.Session.NewResponseWriter(&wire, req.OpenedRequest)
	if err != nil {
		t.Fatal(err)
	}
	if err := rw.WriteHead(head); err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Write([]byte("data: tick\n\n")); err != nil {
		t.Fatal(err)
	}
	if err := rw.Finish(); err != nil {
		t.Fatal(err)
	}
	got, body, err := readResponse(sealed, wire.Bytes())
	if err != nil || got.Status != 200 || string(body) != "data: tick\n\n" {
		t.Fatalf("OpenResponse = status %d body %q, %v, want 200 %q", got.Status, body, err, "data: tick\n\n")
	}
	req.Session.Erase()
	if _, err := req.Session.OpenRequest(sealed.Body[XWingCTBytes:]); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("OpenRequest after Erase = %v, want %v", err, ErrAuthenticationFailed)
	}
}

func TestRouterKeyRefusesBodies(t *testing.T) {
	key := testRouterKey(t)
	sealed, err := testKeySender(t, key).SealRequest(keyRequestPlaintext(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	otherID := counting(0x40, KeyIDBytes)
	other, err := NewKeySender(otherID, key.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	wrongID, err := other.SealRequest(keyRequestPlaintext(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	flip := func(at int) []byte {
		body := bytes.Clone(sealed.Body)
		body[at] ^= 1
		return body
	}
	tests := []struct {
		name string
		body []byte
		want error
	}{
		{"empty", nil, ErrMalformed},
		{"too short for a frame", sealed.Body[:XWingCTBytes+RequestIDBytes+timestampBytes+gcmTagBytes-1], ErrMalformed},
		{"another key ID", wrongID.Body, ErrAuthenticationFailed},
		{"ciphertext flipped", flip(0), ErrAuthenticationFailed},
		{"request ID flipped", flip(XWingCTBytes), ErrAuthenticationFailed},
		{"timestamp flipped", flip(XWingCTBytes + RequestIDBytes), ErrAuthenticationFailed},
		{"frame flipped", flip(len(sealed.Body) - 1), ErrAuthenticationFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := key.OpenRequest(tt.body); !errors.Is(err, tt.want) {
				t.Fatalf("OpenRequest(%s) = %v, want %v", tt.name, err, tt.want)
			}
		})
	}
}

// TestRouterKeyOpensTheShortestRequest: a request with an empty plaintext is
// exactly the length the body check allows, and opens.
func TestRouterKeyOpensTheShortestRequest(t *testing.T) {
	key := testRouterKey(t)
	sealed, err := testKeySender(t, key).SealRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := XWingCTBytes + RequestIDBytes + timestampBytes + gcmTagBytes; len(sealed.Body) != want {
		t.Fatalf("an empty request is %d bytes, want %d", len(sealed.Body), want)
	}
	req, err := key.OpenRequest(sealed.Body)
	if err != nil || len(req.Plaintext) != 0 {
		t.Fatalf("OpenRequest(empty request) = %x, %v, want empty, nil", req.Plaintext, err)
	}
}

func TestRouterKeyErase(t *testing.T) {
	key := testRouterKey(t)
	sealed, err := testKeySender(t, key).SealRequest(keyRequestPlaintext(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	key.Erase()
	if key.dk != nil {
		t.Fatal("Erase kept the decapsulation key")
	}
	if _, err := key.OpenRequest(sealed.Body); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("OpenRequest after Erase = %v, want %v", err, ErrAuthenticationFailed)
	}
}

// TestKeyReplayID: the replay ID is the same for the same sealed bytes and
// differs for another encapsulation under a copied request ID.
func TestKeyReplayID(t *testing.T) {
	key := testRouterKey(t)
	sender := testKeySender(t, key)
	sender.random = bytes.NewReader(append(counting(0x60, RequestIDBytes), counting(0x60, RequestIDBytes)...))
	first, err := sender.SealRequest(keyRequestPlaintext(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	copied, err := sender.SealRequest(keyRequestPlaintext(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	open := func(body []byte) KeyRequest {
		req, err := key.OpenRequest(body)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	a, again, b := open(first.Body), open(first.Body), open(copied.Body)
	if a.ID != b.ID {
		t.Fatalf("request IDs %x and %x, want one copied", a.ID, b.ID)
	}
	if a.ReplayID != again.ReplayID {
		t.Fatalf("replay IDs of the same bytes = %x and %x, want equal", a.ReplayID, again.ReplayID)
	}
	if a.ReplayID == b.ReplayID {
		t.Fatalf("replay IDs of two encapsulations under one request ID = %x, want different", a.ReplayID)
	}
}

func TestDecodeKeyRequest(t *testing.T) {
	tests := []struct {
		name   string
		expect func(*types.TunnelRequest)
		want   error
	}{
		{"both kinds named", nil, nil},
		{"no route digest", func(r *types.TunnelRequest) { r.ExpectRoute = nil }, ErrMalformedEnvelope},
		{"no router digest", func(r *types.TunnelRequest) { r.ExpectRouter = nil }, ErrMalformedEnvelope},
		{"nothing named", func(r *types.TunnelRequest) { r.ExpectRoute, r.ExpectRouter = nil, nil }, ErrMalformedEnvelope},
		{"the empty router digest", func(r *types.TunnelRequest) { r.ExpectRouter = [][]byte{{}} }, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := DecodeKeyRequest(keyRequestPlaintext(t, tt.expect)); !errors.Is(err, tt.want) {
				t.Fatalf("DecodeKeyRequest(%s) = %v, want %v", tt.name, err, tt.want)
			}
		})
	}
	if _, err := DecodeKeyRequest([]byte{0x01}); !errors.Is(err, ErrMalformedEnvelope) {
		t.Fatalf("DecodeKeyRequest(not a map) = %v, want %v", err, ErrMalformedEnvelope)
	}
}

func TestRouterKeyStatement(t *testing.T) {
	keyID, ek, th := counting(0x10, KeyIDBytes), counting(0x00, XWingEKBytes), counting(0x20, 48)
	base, err := RouterKeyStatement(keyID, ek, th)
	if err != nil || len(base) != 48 {
		t.Fatalf("RouterKeyStatement = %x, %v, want 48 bytes", base, err)
	}
	changed := func(b []byte) []byte {
		b = bytes.Clone(b)
		b[0] ^= 1
		return b
	}
	tests := []struct {
		name          string
		keyID, ek, th []byte
		wantErr       bool
	}{
		{name: "another key ID", keyID: changed(keyID), ek: ek, th: th},
		{name: "another key", keyID: keyID, ek: changed(ek), th: th},
		{name: "another transcript", keyID: keyID, ek: ek, th: changed(th)},
		{name: "short key ID", keyID: keyID[1:], ek: ek, th: th, wantErr: true},
		{name: "short key", keyID: keyID, ek: ek[1:], th: th, wantErr: true},
		{name: "short transcript", keyID: keyID, ek: ek, th: th[1:], wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := RouterKeyStatement(tt.keyID, tt.ek, tt.th)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("RouterKeyStatement(%s) = %x, want an error", tt.name, got)
				}
				return
			}
			if err != nil || bytes.Equal(got, base) {
				t.Fatalf("RouterKeyStatement(%s) = %x, %v, want a statement other than %x", tt.name, got, err, base)
			}
		})
	}
}

func TestRouterKeyInputLengths(t *testing.T) {
	if _, err := GenerateRouterKey(make([]byte, KeyIDBytes-1)); err == nil {
		t.Error("GenerateRouterKey(15-byte ID) = nil error, want one")
	}
	if _, err := NewKeySender(make([]byte, KeyIDBytes+1), make([]byte, XWingEKBytes)); err == nil {
		t.Error("NewKeySender(17-byte ID) = nil error, want one")
	}
	if _, err := NewKeySender(make([]byte, KeyIDBytes), make([]byte, XWingEKBytes-1)); err == nil {
		t.Error("NewKeySender(short key) = nil error, want one")
	}
}

// routerKeyVectors pins a router key from a seed, one key request and its
// response, the key statement and inputs that must fail. router_key_commit is
// the report data of the attest_pq_handshake_vectors.json handshake had it
// asked for the router key of routerKeyCommitInputs,
// transcript_without_router_key the report data it has. c8s-verify-js
// consumes the identical file.
type routerKeyVectors struct {
	Description      string        `json:"description"`
	Seed             string        `json:"seed_hex"`
	KeyID            string        `json:"key_id_hex"`
	EncapsulationKey string        `json:"xwing_ek_hex"`
	TranscriptHash   string        `json:"transcript_hash_hex"`
	KeyStatement     string        `json:"key_statement_hex"`
	RouterKeyCommit  string        `json:"router_key_commit"`
	WithoutRouterKey string        `json:"transcript_without_router_key"`
	Ciphertext       string        `json:"xwing_ct_hex"`
	SharedSecret     string        `json:"shared_secret_hex"`
	RequestSecret    string        `json:"request_secret_hex"`
	Exporter         string        `json:"exporter_hex"`
	RequestID        string        `json:"request_id_hex"`
	Timestamp        uint64        `json:"timestamp"`
	ReplayID         string        `json:"replay_id_hex"`
	RequestKey       string        `json:"request_key_hex"`
	RequestPlaintext string        `json:"request_plaintext_hex"`
	RequestBody      string        `json:"request_body_hex"`
	ResponseID       string        `json:"response_id_hex"`
	ResponseKey      string        `json:"response_key_hex"`
	HeadPlaintext    string        `json:"head_plaintext_hex"`
	BodyPlaintext    string        `json:"body_plaintext_hex"`
	ResponseBody     string        `json:"response_body_hex"`
	InvalidCases     []invalidCase `json:"invalid_cases"`
}

// routerKeyCommitInputs is the router key of the router_key_commit vector:
// key_id byte i is i, router_xwing_ek byte i is (i*7+3) mod 256.
func routerKeyCommitInputs() (keyID, ek []byte) {
	ek = make([]byte, XWingEKBytes)
	for i := range ek {
		ek[i] = byte(i*7 + 3)
	}
	return counting(0x00, KeyIDBytes), ek
}

// routerKeyCommitVectors derives the router_key_commit and plain report data
// from the inputs of the pinned handshake vector.
func routerKeyCommitVectors(t *testing.T) (commit, plain []byte) {
	t.Helper()
	raw, err := os.ReadFile(handshakeVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var h handshakeVectors
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	ek, ct, sessionID, nonce := mustHex(t, h.XWingEK), mustHex(t, h.XWingCT), mustHex(t, h.SessionID), mustHex(t, h.Nonce)
	leafDER, caDER, routeDigest := mustHex(t, h.LeafDER), mustHex(t, h.CADER), mustHex(t, h.RouteDigest)
	plain, err = IdentityTranscriptHash(h.FrontDoorMode, ek, ct, sessionID, nonce, leafDER, caDER, routeDigest)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(plain) != h.TranscriptHash {
		t.Fatalf("IdentityTranscriptHash(handshake vector) = %x, want %s", plain, h.TranscriptHash)
	}
	keyID, routerEK := routerKeyCommitInputs()
	commit, err = RouterKeyTranscriptHash(h.FrontDoorMode, ek, ct, sessionID, nonce, leafDER, caDER, routeDigest, keyID, routerEK)
	if err != nil {
		t.Fatal(err)
	}
	return commit, plain
}

// encapsulateWith is X-Wing encapsulation with its 64 random bytes given:
// ML-KEM-768's 32, then the X25519 ephemeral key.
func encapsulateWith(t *testing.T, ek, random []byte) (ct, sharedSecret []byte) {
	t.Helper()
	pkM, pkX := ek[:mlkem.EncapsulationKeySize768], ek[mlkem.EncapsulationKeySize768:]
	ekM, err := mlkem.NewEncapsulationKey768(pkM)
	if err != nil {
		t.Fatal(err)
	}
	ssM, ctM, err := mlkemtest.Encapsulate768(ekM, random[:32])
	if err != nil {
		t.Fatal(err)
	}
	ephemeral, err := ecdh.X25519().NewPrivateKey(random[32:64])
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		t.Fatal(err)
	}
	ssX, err := ephemeral.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	ctX := ephemeral.PublicKey().Bytes()
	h := sha3.New256()
	for _, part := range [][]byte{ssM, ssX, ctX, pkX, []byte(`\./` + `/^\`)} {
		h.Write(part)
	}
	return append(ctM, ctX...), h.Sum(nil)
}

func buildRouterKeyVectors(t *testing.T) routerKeyVectors {
	t.Helper()
	seed, keyID, th := counting(0x00, xwing.SeedSize), counting(0x10, KeyIDBytes), counting(0x20, 48)
	requestID, responseID := counting(0x60, RequestIDBytes), counting(0x70, responseIDBytes)
	const timestamp = 1767225600 // 2026-01-01T00:00:00Z
	dk, err := xwing.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	key, err := newRouterKey(keyID, dk)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := RouterKeyStatement(keyID, key.ek, th)
	if err != nil {
		t.Fatal(err)
	}
	ct, ss := encapsulateWith(t, key.ek, counting(0x80, 64))
	if decapsulated, err := key.decapsulate(ct); err != nil || !bytes.Equal(decapsulated, ss) {
		t.Fatalf("decapsulate(vector ciphertext) = %x, %v, want %x", decapsulated, err, ss)
	}
	requestSecret, exporter, err := deriveKeyRequestSecrets(bytes.Clone(ss), keyID, ct)
	if err != nil {
		t.Fatal(err)
	}

	sender := &KeySender{keyID: keyID, ek: key.ek}
	seal := func(requestID []byte, timestamp uint64, plaintext []byte) *SealedRequest {
		sender.random = bytes.NewReader(requestID)
		sender.now = func() time.Time { return time.Unix(int64(timestamp), 0) }
		sealed, err := sender.seal(ct, bytes.Clone(ss), plaintext)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	plaintext := keyRequestPlaintext(t, nil)
	sealed := seal(requestID, timestamp, plaintext)
	req, err := key.OpenRequest(sealed.Body)
	if err != nil {
		t.Fatal(err)
	}
	req.Session.random = bytes.NewReader(responseID)
	head := types.TunnelResponseHead{Status: 200, Headers: []types.HeaderField{{Name: "Content-Type", Value: "text/event-stream"}}}
	event := []byte("data: hello\n\n")
	var wire bytes.Buffer
	rw, err := req.Session.NewResponseWriter(&wire, req.OpenedRequest)
	if err != nil {
		t.Fatal(err)
	}
	if err := rw.WriteHead(head); err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Write(event); err != nil {
		t.Fatal(err)
	}
	if err := rw.Finish(); err != nil {
		t.Fatal(err)
	}
	b := &vectorBuilder{t: t, holder: &Holder{requestSecret: requestSecret}}
	// The right request secret, the wrong key ID in the associated data.
	wrongAAD := &Holder{
		sessionID:     counting(0x40, KeyIDBytes),
		requestSecret: requestSecret,
		random:        bytes.NewReader(counting(0x61, RequestIDBytes)),
		now:           sender.now,
	}
	wrongAADSealed, err := wrongAAD.SealRequest(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	short := sealed.Body[:XWingCTBytes+RequestIDBytes+timestampBytes+gcmTagBytes-1]
	commit, plain := routerKeyCommitVectors(t)
	return routerKeyVectors{
		Description:      "c8s attest-pq router key golden vectors: a key from its seed, its key statement for a transcript, one key request (recorded X-Wing ciphertext and shared secret) and its streamed response, and request bodies the service must refuse. Shared verbatim with c8s-verify-js.",
		Seed:             hex.EncodeToString(seed),
		KeyID:            hex.EncodeToString(keyID),
		EncapsulationKey: hex.EncodeToString(key.ek),
		TranscriptHash:   hex.EncodeToString(th),
		KeyStatement:     hex.EncodeToString(statement),
		RouterKeyCommit:  hex.EncodeToString(commit),
		WithoutRouterKey: hex.EncodeToString(plain),
		Ciphertext:       hex.EncodeToString(ct),
		SharedSecret:     hex.EncodeToString(ss),
		RequestSecret:    hex.EncodeToString(requestSecret),
		Exporter:         hex.EncodeToString(exporter),
		RequestID:        hex.EncodeToString(requestID),
		Timestamp:        timestamp,
		ReplayID:         hex.EncodeToString(req.ReplayID[:]),
		RequestKey:       b.requestKey(sealed),
		RequestPlaintext: hex.EncodeToString(plaintext),
		RequestBody:      hex.EncodeToString(sealed.Body),
		ResponseID:       hex.EncodeToString(responseID),
		ResponseKey:      b.responseKey(sealed, responseID),
		HeadPlaintext:    hex.EncodeToString(b.encode(head)),
		BodyPlaintext:    hex.EncodeToString(event),
		ResponseBody:     hex.EncodeToString(wire.Bytes()),
		InvalidCases: []invalidCase{
			{
				Name:        "short_body",
				RequestBody: hex.EncodeToString(short),
				Want:        "malformed",
			},
			{
				Name:        "wrong_key_id_in_associated_data",
				RequestBody: hex.EncodeToString(append(bytes.Clone(ct), wrongAADSealed.Body...)),
				Want:        "authentication_failed",
			},
			{
				Name:        "no_expect_route",
				RequestBody: hex.EncodeToString(seal(counting(0x62, RequestIDBytes), timestamp, keyRequestPlaintext(t, func(r *types.TunnelRequest) { r.ExpectRoute = nil })).Body),
				Want:        "malformed_envelope",
			},
			{
				Name:        "no_expect_router",
				RequestBody: hex.EncodeToString(seal(counting(0x63, RequestIDBytes), timestamp, keyRequestPlaintext(t, func(r *types.TunnelRequest) { r.ExpectRouter = nil })).Body),
				Want:        "malformed_envelope",
			},
		},
	}
}

// TestRouterKeyGoldenVectors pins the router key's wire contract. Run with
// -update after a deliberate contract change, and update the copy in
// c8s-verify-js.
func TestRouterKeyGoldenVectors(t *testing.T) {
	built := buildRouterKeyVectors(t)
	if *update {
		out, err := json.MarshalIndent(built, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(routerKeyVectorsPath, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(routerKeyVectorsPath)
	if err != nil {
		t.Fatalf("read %s (generate with -update): %v", routerKeyVectorsPath, err)
	}
	var pinned routerKeyVectors
	if err := json.Unmarshal(raw, &pinned); err != nil {
		t.Fatal(err)
	}
	got, _ := json.MarshalIndent(built, "", "  ")
	want, _ := json.MarshalIndent(pinned, "", "  ")
	if !bytes.Equal(got, want) {
		t.Fatal("derived vectors differ from the pinned file; regenerate with -update after a deliberate contract change")
	}
	checkPinnedRouterKey(t, pinned)
}

// checkPinnedRouterKey opens the pinned wire bytes with the exported API and
// the pinned request secret, as another client would.
func checkPinnedRouterKey(t *testing.T, pinned routerKeyVectors) {
	dk, err := xwing.NewKeyFromSeed(mustHex(t, pinned.Seed))
	if err != nil {
		t.Fatal(err)
	}
	key, err := newRouterKey(mustHex(t, pinned.KeyID), dk)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(key.EncapsulationKey()) != pinned.EncapsulationKey {
		t.Fatal("the seed's encapsulation key differs from the pinned one")
	}
	statement, err := RouterKeyStatement(key.ID(), key.EncapsulationKey(), mustHex(t, pinned.TranscriptHash))
	if err != nil || hex.EncodeToString(statement) != pinned.KeyStatement {
		t.Fatalf("RouterKeyStatement(pinned) = %x, %v, want %s", statement, err, pinned.KeyStatement)
	}
	req, err := key.OpenRequest(mustHex(t, pinned.RequestBody))
	if err != nil || hex.EncodeToString(req.Plaintext) != pinned.RequestPlaintext || req.Timestamp != pinned.Timestamp {
		t.Fatalf("OpenRequest(pinned) = %x at %d, %v, want %s at %d", req.Plaintext, req.Timestamp, err, pinned.RequestPlaintext, pinned.Timestamp)
	}
	if hex.EncodeToString(req.Session.Exporter()) != pinned.Exporter || hex.EncodeToString(req.ReplayID[:]) != pinned.ReplayID {
		t.Fatalf("OpenRequest(pinned) exporter %x replay ID %x, want %s and %s", req.Session.Exporter(), req.ReplayID, pinned.Exporter, pinned.ReplayID)
	}
	if _, err := DecodeKeyRequest(req.Plaintext); err != nil {
		t.Fatalf("DecodeKeyRequest(pinned) = %v, want nil", err)
	}
	sealed := &SealedRequest{id: req.ID, timestamp: req.Timestamp, sessionID: key.ID(), requestSecret: mustHex(t, pinned.RequestSecret)}
	head, body, err := readResponse(sealed, mustHex(t, pinned.ResponseBody))
	if err != nil || head.Status != 200 || hex.EncodeToString(body) != pinned.BodyPlaintext {
		t.Fatalf("OpenResponse(pinned) = status %d body %x, %v, want 200 body %s", head.Status, body, err, pinned.BodyPlaintext)
	}
	for _, c := range pinned.InvalidCases {
		want, ok := invalidWants[c.Want]
		if !ok {
			t.Fatalf("%s: unknown want %q", c.Name, c.Want)
		}
		opened, err := key.OpenRequest(mustHex(t, c.RequestBody))
		if err == nil {
			_, err = DecodeKeyRequest(opened.Plaintext)
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: open key request = %v, want %v", c.Name, err, want)
		}
	}
}
