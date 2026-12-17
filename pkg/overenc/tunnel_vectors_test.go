package overenc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const tunnelVectorsPath = "testdata/tunnel_v2_vectors.json"

// tunnelVectors pins the session secrets, one request and its streamed
// response, then further responses to that request, further requests, inputs
// that must fail, and the following session of the same handshake.
// c8s-verify-js consumes the identical file.
type tunnelVectors struct {
	Description       string         `json:"description"`
	SharedSecret      string         `json:"shared_secret_hex"`
	TranscriptHash    string         `json:"transcript_hash_hex"`
	SessionID         string         `json:"session_id_hex"`
	RequestSecret     string         `json:"request_secret_hex"`
	Exporter          string         `json:"exporter_hex"`
	RequestID         string         `json:"request_id_hex"`
	Timestamp         uint64         `json:"timestamp"`
	RequestKey        string         `json:"request_key_hex"`
	RequestPlaintext  string         `json:"request_plaintext_hex"`
	RequestBody       string         `json:"request_body_hex"`
	ResponseID        string         `json:"response_id_hex"`
	ResponseKey       string         `json:"response_key_hex"`
	ResponseFrames    []frameVector  `json:"response_frames"`
	ResponseBody      string         `json:"response_body_hex"`
	ResponseBodyBytes string         `json:"response_body_plaintext_hex"`
	ResponseCases     []responseCase `json:"response_cases"`
	RequestCases      []requestCase  `json:"request_cases"`
	InvalidCases      []invalidCase  `json:"invalid_cases"`
	Following         followingCase  `json:"following_session"`
}

// followingCase is the following session of the same handshake: its request
// secret, and one request and its response sealed under it.
type followingCase struct {
	RequestSecret    string `json:"request_secret_hex"`
	RequestID        string `json:"request_id_hex"`
	Timestamp        uint64 `json:"timestamp"`
	RequestKey       string `json:"request_key_hex"`
	RequestPlaintext string `json:"request_plaintext_hex"`
	RequestBody      string `json:"request_body_hex"`
	ResponseID       string `json:"response_id_hex"`
	ResponseKey      string `json:"response_key_hex"`
	HeadPlaintext    string `json:"head_plaintext_hex"`
	BodyPlaintext    string `json:"body_plaintext_hex"`
	ResponseBody     string `json:"response_body_hex"`
}

// frameVector is one response frame: frame_hex is final || be32(len) || ciphertext.
type frameVector struct {
	Final     bool   `json:"final"`
	Plaintext string `json:"plaintext_hex"`
	Frame     string `json:"frame_hex"`
}

// responseCase is another response to the main request. head_plaintext_hex
// is frame 0's plaintext; a refusal has no body.
type responseCase struct {
	Name          string         `json:"name"`
	ResponseID    string         `json:"response_id_hex"`
	ResponseKey   string         `json:"response_key_hex"`
	HeadPlaintext string         `json:"head_plaintext_hex"`
	Status        int            `json:"status"`
	Refusal       *refusalVector `json:"refusal,omitempty"`
	BodyPlaintext string         `json:"body_plaintext_hex"`
	ResponseBody  string         `json:"response_body_hex"`
}

type refusalVector struct {
	Error       string `json:"error"`
	Time        uint64 `json:"time,omitempty"`
	RouteDigest string `json:"route_digest_hex,omitempty"`
	TACertPEM   string `json:"ta_cert_pem,omitempty"`
}

type requestCase struct {
	Name             string   `json:"name"`
	RequestID        string   `json:"request_id_hex"`
	Timestamp        uint64   `json:"timestamp"`
	RequestKey       string   `json:"request_key_hex"`
	RequestPlaintext string   `json:"request_plaintext_hex"`
	RequestBody      string   `json:"request_body_hex"`
	ExpectRoute      []string `json:"expect_route_hex"`
	ExpectRouter     []string `json:"expect_router_hex"`
}

// invalidCase is a request body for the server or a response body to the main
// request for the holder. want is authentication_failed, malformed (the
// framing) or malformed_envelope (an authenticated plaintext).
type invalidCase struct {
	Name         string `json:"name"`
	RequestBody  string `json:"request_body_hex,omitempty"`
	ResponseBody string `json:"response_body_hex,omitempty"`
	Want         string `json:"want"`
}

var invalidWants = map[string]error{
	"authentication_failed": ErrAuthenticationFailed,
	"malformed":             ErrMalformed,
	"malformed_envelope":    ErrMalformedEnvelope,
}

// counting returns n bytes counting up from start, so a reversed or shifted
// input shows in the vectors.
func counting(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func hexList(items [][]byte) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = hex.EncodeToString(item)
	}
	return out
}

// vectorBuilder seals with pinned randomness and clock; nothing is random.
type vectorBuilder struct {
	t      *testing.T
	holder *Holder
	server *ServerSession
}

func (b *vectorBuilder) seal(requestID []byte, timestamp uint64, plaintext []byte) *SealedRequest {
	b.holder.random = bytes.NewReader(requestID)
	b.holder.now = func() time.Time { return time.Unix(int64(timestamp), 0) }
	sealed, err := b.holder.SealRequest(plaintext)
	if err != nil {
		b.t.Fatal(err)
	}
	return sealed
}

// respond answers sealed under responseID through write.
func (b *vectorBuilder) respond(sealed *SealedRequest, responseID []byte, write func(*ResponseWriter) error) []byte {
	b.server.random = bytes.NewReader(responseID)
	var wire bytes.Buffer
	rw, err := b.server.NewResponseWriter(&wire, openedRequest(sealed))
	if err != nil {
		b.t.Fatal(err)
	}
	if err := write(rw); err != nil {
		b.t.Fatal(err)
	}
	return wire.Bytes()
}

func (b *vectorBuilder) requestKey(sealed *SealedRequest) string {
	key, err := hkdfKey(b.holder.requestSecret, requestSalt(sealed.id, sealed.timestamp), hkdfInfoRequestKey, keyBytes)
	if err != nil {
		b.t.Fatal(err)
	}
	return hex.EncodeToString(key)
}

func (b *vectorBuilder) responseKey(sealed *SealedRequest, responseID []byte) string {
	key, err := hkdfKey(b.holder.requestSecret, append(requestSalt(sealed.id, sealed.timestamp), responseID...), hkdfInfoResponseKey, keyBytes)
	if err != nil {
		b.t.Fatal(err)
	}
	return hex.EncodeToString(key)
}

func (b *vectorBuilder) encode(v any) []byte {
	out, err := envelopeEncoder.Marshal(v)
	if err != nil {
		b.t.Fatal(err)
	}
	return out
}

// buildTunnelVectors derives the vectors from fixed inputs.
func buildTunnelVectors(t *testing.T) tunnelVectors {
	t.Helper()
	ss, th, sessionID := counting(0x00, 32), counting(0x20, 48), counting(0x50, SessionIDBytes)
	requestID, responseID := counting(0x60, RequestIDBytes), counting(0x70, responseIDBytes)
	const timestamp = 1767225600 // 2026-01-01T00:00:00Z

	holder, err := NewHolder(ss, th, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServerSession(ss, th, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	b := &vectorBuilder{t: t, holder: holder, server: server}

	requestPlaintext, err := EncodeRequest(types.TunnelRequest{
		Method:  "POST",
		Path:    "/v1/chat/completions",
		Headers: []types.HeaderField{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"stream":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	head := types.TunnelResponseHead{
		Status:  200,
		Headers: []types.HeaderField{{Name: "Content-Type", Value: "text/event-stream"}},
	}
	event := []byte("data: hello\n\n")

	sealed := b.seal(requestID, timestamp, requestPlaintext)
	responseWire := b.respond(sealed, responseID, func(rw *ResponseWriter) error {
		if err := rw.WriteHead(head); err != nil {
			return err
		}
		if _, err := rw.Write(event); err != nil {
			return err
		}
		return rw.Finish()
	})
	_, frames := splitFrames(t, responseWire)
	plaintexts := [][]byte{b.encode(head), event, nil}
	frameVectors := make([]frameVector, len(frames))
	for i, frame := range frames {
		frameVectors[i] = frameVector{
			Final:     frame[0] == frameFinal,
			Plaintext: hex.EncodeToString(plaintexts[i]),
			Frame:     hex.EncodeToString(frame),
		}
	}
	return tunnelVectors{
		Description:       "c8s attest-pq record layer v2 golden vectors: session secrets; one request and its streamed response (head, one body frame, empty final frame); more responses to that request, including sealed refusals; more requests; and inputs that must fail. Shared verbatim with c8s-verify-js.",
		SharedSecret:      hex.EncodeToString(ss),
		TranscriptHash:    hex.EncodeToString(th),
		SessionID:         hex.EncodeToString(sessionID),
		RequestSecret:     hex.EncodeToString(holder.requestSecret),
		Exporter:          hex.EncodeToString(holder.exporter),
		RequestID:         hex.EncodeToString(requestID),
		Timestamp:         timestamp,
		RequestKey:        b.requestKey(sealed),
		RequestPlaintext:  hex.EncodeToString(requestPlaintext),
		RequestBody:       hex.EncodeToString(sealed.Body),
		ResponseID:        hex.EncodeToString(responseID),
		ResponseKey:       b.responseKey(sealed, responseID),
		ResponseFrames:    frameVectors,
		ResponseBody:      hex.EncodeToString(responseWire),
		ResponseBodyBytes: hex.EncodeToString(event),
		ResponseCases:     buildResponseCases(b, sealed),
		RequestCases:      buildRequestCases(b),
		InvalidCases:      buildInvalidCases(b, sealed, frames, responseWire),
		Following:         buildFollowingCase(t, ss, th, sessionID, requestPlaintext, head, event),
	}
}

func buildFollowingCase(t *testing.T, ss, th, sessionID, requestPlaintext []byte, head types.TunnelResponseHead, event []byte) followingCase {
	holder, err := NewFollowingHolder(ss, th, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewFollowingServerSession(ss, th, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	b := &vectorBuilder{t: t, holder: holder, server: server}
	requestID, responseID := counting(0x62, RequestIDBytes), counting(0x72, responseIDBytes)
	const timestamp = 1767225603
	sealed := b.seal(requestID, timestamp, requestPlaintext)
	wire := b.respond(sealed, responseID, func(rw *ResponseWriter) error {
		if err := rw.WriteHead(head); err != nil {
			return err
		}
		if _, err := rw.Write(event); err != nil {
			return err
		}
		return rw.Finish()
	})
	return followingCase{
		RequestSecret:    hex.EncodeToString(holder.requestSecret),
		RequestID:        hex.EncodeToString(requestID),
		Timestamp:        timestamp,
		RequestKey:       b.requestKey(sealed),
		RequestPlaintext: hex.EncodeToString(requestPlaintext),
		RequestBody:      hex.EncodeToString(sealed.Body),
		ResponseID:       hex.EncodeToString(responseID),
		ResponseKey:      b.responseKey(sealed, responseID),
		HeadPlaintext:    hex.EncodeToString(b.encode(head)),
		BodyPlaintext:    hex.EncodeToString(event),
		ResponseBody:     hex.EncodeToString(wire),
	}
}

func buildResponseCases(b *vectorBuilder, sealed *SealedRequest) []responseCase {
	var cases []responseCase
	add := func(name string, responseID []byte, frame0 any, body []byte, write func(*ResponseWriter) error) {
		c := responseCase{
			Name:          name,
			ResponseID:    hex.EncodeToString(responseID),
			ResponseKey:   b.responseKey(sealed, responseID),
			HeadPlaintext: hex.EncodeToString(b.encode(frame0)),
			BodyPlaintext: hex.EncodeToString(body),
			ResponseBody:  hex.EncodeToString(b.respond(sealed, responseID, write)),
		}
		switch frame0 := frame0.(type) {
		case types.TunnelResponseHead:
			c.Status = frame0.Status
		case types.TunnelRefusal:
			c.Status = frame0.Status
			c.Refusal = &refusalVector{
				Error:       frame0.Code,
				Time:        frame0.Time,
				RouteDigest: hex.EncodeToString(frame0.RouteDigest),
				TACertPEM:   frame0.TACertPEM,
			}
		}
		cases = append(cases, c)
	}

	headOnly := types.TunnelResponseHead{Status: 204}
	add("head_only", counting(0x80, responseIDBytes), headOnly, nil, func(rw *ResponseWriter) error {
		return rw.WriteHeadOnly(headOnly)
	})

	stream := types.TunnelResponseHead{
		Status:  200,
		Headers: []types.HeaderField{{Name: "Content-Type", Value: "application/octet-stream"}},
	}
	large := counting(0x00, maxFramePlaintext+100)
	add("body_across_a_full_frame", counting(0x81, responseIDBytes), stream, large, func(rw *ResponseWriter) error {
		if err := rw.WriteHead(stream); err != nil {
			return err
		}
		if _, err := rw.Write(large); err != nil {
			return err
		}
		return rw.Finish()
	})

	for i, refusal := range []struct {
		name    string
		refusal types.TunnelRefusal
	}{
		{
			name:    "refusal_plain",
			refusal: types.TunnelRefusal{Status: 400, Code: types.ErrorCodeRequestReplayed},
		},
		{
			name:    "refusal_clock_skew",
			refusal: types.TunnelRefusal{Status: 400, Code: types.ErrorCodeClockSkew, Time: 1767225500},
		},
		{
			name: "refusal_route_digest_changed",
			refusal: types.TunnelRefusal{
				Status:      503,
				Code:        types.ErrorCodeRouteDigestChanged,
				RouteDigest: counting(0xa0, routeDigestBytes),
			},
		},
		{
			name: "refusal_router_digest_changed",
			refusal: types.TunnelRefusal{
				Status:    503,
				Code:      types.ErrorCodeRouterDigestChanged,
				TACertPEM: "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n",
			},
		},
	} {
		add(refusal.name, counting(0x90+byte(i), responseIDBytes), refusal.refusal, nil, func(rw *ResponseWriter) error {
			return rw.WriteRefusal(refusal.refusal)
		})
	}
	return cases
}

func buildRequestCases(b *vectorBuilder) []requestCase {
	req := types.TunnelRequest{
		Method:       "GET",
		Path:         "/v1/models",
		ExpectRoute:  [][]byte{counting(0xb0, routeDigestBytes), counting(0xc0, routeDigestBytes)},
		ExpectRouter: [][]byte{counting(0xd0, 32), {}},
	}
	plaintext, err := EncodeRequest(req)
	if err != nil {
		b.t.Fatal(err)
	}
	requestID := counting(0x61, RequestIDBytes)
	const timestamp = 1767225601
	sealed := b.seal(requestID, timestamp, plaintext)
	return []requestCase{{
		Name:             "expect_digests",
		RequestID:        hex.EncodeToString(requestID),
		Timestamp:        timestamp,
		RequestKey:       b.requestKey(sealed),
		RequestPlaintext: hex.EncodeToString(plaintext),
		RequestBody:      hex.EncodeToString(sealed.Body),
		ExpectRoute:      hexList(req.ExpectRoute),
		ExpectRouter:     hexList(req.ExpectRouter),
	}}
}

// rawMap encodes a definite-length CBOR map of fewer than 24 pairs, in the
// order given and without checking for repeated keys.
func rawMap(t *testing.T, pairs ...any) []byte {
	t.Helper()
	out := []byte{0xa0 | byte(len(pairs)/2)}
	for _, item := range pairs {
		encoded, err := cbor.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, encoded...)
	}
	return out
}

func buildInvalidCases(b *vectorBuilder, sealed *SealedRequest, frames [][]byte, responseWire []byte) []invalidCase {
	responseID := responseWire[:responseIDBytes]
	lastFrame := bytes.Clone(frames[2])
	lastFrame[0] = frameMore
	// sealHead seals plaintext as a final frame 0, bypassing the encoder.
	sealHead := func(responseID []byte, plaintext []byte) string {
		return hex.EncodeToString(b.respond(sealed, responseID, func(rw *ResponseWriter) error {
			return rw.writeFrame(rw.responseID[:], plaintext, frameFinal)
		}))
	}
	sealRequest := func(requestID []byte, plaintext []byte) string {
		return hex.EncodeToString(b.seal(requestID, 1767225602, plaintext).Body)
	}
	return []invalidCase{
		{
			Name:         "response_final_byte_flipped",
			ResponseBody: hex.EncodeToString(bytes.Join([][]byte{responseID, frames[0], frames[1], lastFrame}, nil)),
			Want:         "authentication_failed",
		},
		{
			Name:         "response_frames_swapped",
			ResponseBody: hex.EncodeToString(bytes.Join([][]byte{responseID, frames[0], frames[2], frames[1]}, nil)),
			Want:         "authentication_failed",
		},
		{
			Name:         "response_trailing_byte",
			ResponseBody: hex.EncodeToString(append(bytes.Clone(responseWire), 0x00)),
			Want:         "malformed",
		},
		{
			Name:         "response_head_duplicated_key",
			ResponseBody: sealHead(counting(0xe0, responseIDBytes), rawMap(b.t, "status", 200, "status", 204)),
			Want:         "malformed_envelope",
		},
		{
			Name:         "response_head_wrong_member_type",
			ResponseBody: sealHead(counting(0xe1, responseIDBytes), rawMap(b.t, "status", "200")),
			Want:         "malformed_envelope",
		},
		{
			Name:        "request_duplicated_key",
			RequestBody: sealRequest(counting(0xf0, RequestIDBytes), rawMap(b.t, "method", "GET", "path", "/", "method", "POST")),
			Want:        "malformed_envelope",
		},
		{
			Name:        "request_wrong_member_type",
			RequestBody: sealRequest(counting(0xf1, RequestIDBytes), rawMap(b.t, "method", "GET", "path", "/", "body", "text")),
			Want:        "malformed_envelope",
		},
	}
}

// TestTunnelGoldenVectors pins the v2 wire contract. Run with -update after a
// deliberate contract change, and update the copy in c8s-verify-js.
func TestTunnelGoldenVectors(t *testing.T) {
	built := buildTunnelVectors(t)
	if *update {
		out, err := json.MarshalIndent(built, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tunnelVectorsPath, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(tunnelVectorsPath)
	if err != nil {
		t.Fatalf("read %s (generate with -update): %v", tunnelVectorsPath, err)
	}
	var pinned tunnelVectors
	if err := json.Unmarshal(raw, &pinned); err != nil {
		t.Fatal(err)
	}
	got, _ := json.MarshalIndent(built, "", "  ")
	want, _ := json.MarshalIndent(pinned, "", "  ")
	if !bytes.Equal(got, want) {
		t.Fatal("derived vectors differ from the pinned file; regenerate with -update after a deliberate contract change")
	}
	checkPinnedVectors(t, pinned)
	checkPinnedFollowing(t, pinned)
}

// checkPinnedFollowing opens the following session's pinned request and
// response, and checks that the strict session opens neither.
func checkPinnedFollowing(t *testing.T, pinned tunnelVectors) {
	f := pinned.Following
	if f.RequestSecret == pinned.RequestSecret {
		t.Fatal("the following and the strict request secrets are equal")
	}
	ss, th, sessionID := mustHex(t, pinned.SharedSecret), mustHex(t, pinned.TranscriptHash), mustHex(t, pinned.SessionID)
	strict, err := NewServerSession(ss, th, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strict.OpenRequest(mustHex(t, f.RequestBody)); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("strict OpenRequest(following request) = %v, want %v", err, ErrAuthenticationFailed)
	}
	server, err := NewFollowingServerSession(ss, th, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	req, err := server.OpenRequest(mustHex(t, f.RequestBody))
	if err != nil || hex.EncodeToString(req.Plaintext) != f.RequestPlaintext || req.Timestamp != f.Timestamp {
		t.Fatalf("following OpenRequest(pinned) = %x at %d, %v, want %s at %d", req.Plaintext, req.Timestamp, err, f.RequestPlaintext, f.Timestamp)
	}
	holder, err := NewHolderFromSecret(sessionID, mustHex(t, f.RequestSecret))
	if err != nil {
		t.Fatal(err)
	}
	sealed := &SealedRequest{id: req.ID, timestamp: req.Timestamp, sessionID: holder.sessionID, requestSecret: holder.requestSecret}
	head, body, err := readResponse(sealed, mustHex(t, f.ResponseBody))
	if err != nil || head.Status != 200 || hex.EncodeToString(body) != f.BodyPlaintext {
		t.Fatalf("following OpenResponse(pinned) = status %d body %x, %v, want 200 body %s", head.Status, body, err, f.BodyPlaintext)
	}
	sealed.requestSecret = mustHex(t, pinned.RequestSecret)
	if _, _, err := readResponse(sealed, mustHex(t, f.ResponseBody)); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("strict OpenResponse(following response) = %v, want %v", err, ErrAuthenticationFailed)
	}
}

// checkPinnedVectors opens the pinned wire bytes with the API alone, as
// another client would.
func checkPinnedVectors(t *testing.T, pinned tunnelVectors) {
	holder, err := NewHolderFromSecret(mustHex(t, pinned.SessionID), mustHex(t, pinned.RequestSecret))
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServerSession(mustHex(t, pinned.SharedSecret), mustHex(t, pinned.TranscriptHash), mustHex(t, pinned.SessionID))
	if err != nil {
		t.Fatal(err)
	}
	req, err := server.OpenRequest(mustHex(t, pinned.RequestBody))
	if err != nil || hex.EncodeToString(req.Plaintext) != pinned.RequestPlaintext || req.Timestamp != pinned.Timestamp {
		t.Fatalf("OpenRequest(pinned) = %x at %d, %v, want %s at %d", req.Plaintext, req.Timestamp, err, pinned.RequestPlaintext, pinned.Timestamp)
	}
	if _, err := DecodeRequest(req.Plaintext); err != nil {
		t.Fatalf("DecodeRequest(pinned) = %v, want nil", err)
	}
	sealed := &SealedRequest{id: req.ID, timestamp: req.Timestamp, sessionID: holder.sessionID, requestSecret: holder.requestSecret}
	open := func(wire string) (types.TunnelResponseHead, []byte, error) {
		return readResponse(sealed, mustHex(t, wire))
	}

	head, body, err := open(pinned.ResponseBody)
	if err != nil || head.Status != 200 || hex.EncodeToString(body) != pinned.ResponseBodyBytes {
		t.Fatalf("OpenResponse(pinned) = status %d body %x, %v, want 200 body %s", head.Status, body, err, pinned.ResponseBodyBytes)
	}

	for _, c := range pinned.ResponseCases {
		head, body, err := open(c.ResponseBody)
		var refusal *RefusalError
		switch {
		case c.Refusal != nil:
			if !errors.As(err, &refusal) || refusal.Status != c.Status || refusal.Code != c.Refusal.Error || refusal.Time != c.Refusal.Time ||
				hex.EncodeToString(refusal.RouteDigest) != c.Refusal.RouteDigest || refusal.TACertPEM != c.Refusal.TACertPEM {
				t.Errorf("%s: OpenResponse = %v, want refusal %+v", c.Name, err, *c.Refusal)
			}
		case err != nil || head.Status != c.Status || hex.EncodeToString(body) != c.BodyPlaintext:
			t.Errorf("%s: OpenResponse = status %d, %d body bytes, %v, want status %d, %d body bytes", c.Name, head.Status, len(body), err, c.Status, len(c.BodyPlaintext)/2)
		}
	}

	for _, c := range pinned.RequestCases {
		opened, err := server.OpenRequest(mustHex(t, c.RequestBody))
		if err != nil || hex.EncodeToString(opened.Plaintext) != c.RequestPlaintext {
			t.Fatalf("%s: OpenRequest = %x, %v, want %s", c.Name, opened.Plaintext, err, c.RequestPlaintext)
		}
		decoded, err := DecodeRequest(opened.Plaintext)
		if err != nil || !slices.Equal(hexList(decoded.ExpectRoute), c.ExpectRoute) || !slices.Equal(hexList(decoded.ExpectRouter), c.ExpectRouter) {
			t.Errorf("%s: DecodeRequest = route %x router %x, %v, want %v and %v", c.Name, decoded.ExpectRoute, decoded.ExpectRouter, err, c.ExpectRoute, c.ExpectRouter)
		}
	}

	for _, c := range pinned.InvalidCases {
		want, ok := invalidWants[c.Want]
		if !ok {
			t.Fatalf("%s: unknown want %q", c.Name, c.Want)
		}
		if c.RequestBody != "" {
			opened, err := server.OpenRequest(mustHex(t, c.RequestBody))
			if err == nil {
				_, err = DecodeRequest(opened.Plaintext)
			}
			if !errors.Is(err, want) {
				t.Errorf("%s: open request = %v, want %v", c.Name, err, want)
			}
			continue
		}
		if _, _, err := open(c.ResponseBody); !errors.Is(err, want) {
			t.Errorf("%s: OpenResponse = %v, want %v", c.Name, err, want)
		}
	}
}
