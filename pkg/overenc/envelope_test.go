package overenc

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

var (
	cborNull  = cbor.RawMessage{0xf6}
	digest32  = bytes.Repeat([]byte{0xab}, routeDigestBytes)
	nineBytes = [][]byte{digest32, digest32, digest32, digest32, digest32, digest32, digest32, digest32, digest32}
)

func TestRequestEnvelopeRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		req  types.TunnelRequest
	}{
		{
			name: "method and path only",
			req:  types.TunnelRequest{Method: "GET", Path: "/"},
		},
		{
			name: "every member",
			req: types.TunnelRequest{
				Method:       "POST",
				Path:         "/v1",
				Headers:      []types.HeaderField{{Name: "Set-Cookie", Value: "a"}, {Name: "Set-Cookie", Value: "b"}},
				Body:         []byte("body"),
				ExpectRoute:  [][]byte{digest32},
				ExpectRouter: [][]byte{digest32, nil},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plaintext, err := EncodeRequest(tt.req)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeRequest(plaintext)
			want := tt.req
			if want.ExpectRouter != nil {
				want.ExpectRouter = [][]byte{digest32, {}}
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("DecodeRequest(EncodeRequest(%+v)) = %+v, %v, want %+v", tt.req, got, err, want)
			}
		})
	}
}

func TestEncodeRequestRejectsWhatDecodeRejects(t *testing.T) {
	tests := []struct {
		name string
		req  types.TunnelRequest
	}{
		{name: "nine route digests", req: types.TunnelRequest{Method: "GET", Path: "/", ExpectRoute: nineBytes}},
		{name: "short route digest", req: types.TunnelRequest{Method: "GET", Path: "/", ExpectRoute: [][]byte{digest32[:31]}}},
		{name: "nine router digests", req: types.TunnelRequest{Method: "GET", Path: "/", ExpectRouter: nineBytes}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := EncodeRequest(tt.req); !errors.Is(err, ErrMalformedEnvelope) {
				t.Fatalf("EncodeRequest(%+v) = %v, want %v", tt.req, err, ErrMalformedEnvelope)
			}
		})
	}
}

func TestDecodeRequest(t *testing.T) {
	get := []any{"method", "GET", "path", "/"}
	with := func(pairs ...any) []any { return append(append([]any{}, get...), pairs...) }
	wide := map[string]any{"method": "GET", "path": "/"}
	for i := range 22 {
		wide[fmt.Sprintf("future%d", i)] = i
	}
	widePlaintext, err := cbor.Marshal(wide)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		plaintext []byte
		wantErr   bool
	}{
		{name: "minimal", plaintext: rawMap(t, get...)},
		{name: "unknown members ignored", plaintext: rawMap(t, with("future", map[string]int{"a": 1}, "other", cborNull)...)},
		{name: "empty headers", plaintext: rawMap(t, with("headers", []any{})...)},
		{name: "empty router digest", plaintext: rawMap(t, with("expect_router", [][]byte{{}})...)},
		{name: "eight route digests", plaintext: rawMap(t, with("expect_route", nineBytes[:maxExpectedDigests])...)},
		{name: "eight router digests", plaintext: rawMap(t, with("expect_router", nineBytes[:maxExpectedDigests])...)},
		{name: "24 members", plaintext: widePlaintext},
		{name: "empty input", plaintext: nil, wantErr: true},
		{name: "array", plaintext: []byte{0x80}, wantErr: true},
		{name: "null", plaintext: cborNull, wantErr: true},
		{name: "indefinite-length map", plaintext: []byte{0xbf, 0x66, 'm', 'e', 't', 'h', 'o', 'd', 0x63, 'G', 'E', 'T', 0xff}, wantErr: true},
		{name: "indefinite-length text", plaintext: rawMap(t, "method", cbor.RawMessage{0x7f, 0x63, 'G', 'E', 'T', 0xff}, "path", "/"), wantErr: true},
		{name: "trailing data", plaintext: append(rawMap(t, get...), 0x00), wantErr: true},
		{name: "duplicated key", plaintext: rawMap(t, with("method", "POST")...), wantErr: true},
		{name: "integer key", plaintext: rawMap(t, with(1, "x")...), wantErr: true},
		{name: "byte string key", plaintext: rawMap(t, with([]byte("k"), "x")...), wantErr: true},
		{name: "null key", plaintext: rawMap(t, with(cborNull, 1)...), wantErr: true},
		{name: "undefined key", plaintext: rawMap(t, with(cbor.RawMessage{0xf7}, 1)...), wantErr: true},
		{name: "tagged known key", plaintext: rawMap(t, cbor.Tag{Number: 32, Content: "method"}, "GET", "path", "/"), wantErr: true},
		{name: "tagged unknown key", plaintext: rawMap(t, with(cbor.Tag{Number: 32, Content: "future"}, 1)...), wantErr: true},
		{name: "tagged key after its text twin", plaintext: rawMap(t, with(cbor.Tag{Number: 32, Content: "method"}, "POST")...), wantErr: true},
		{name: "null key after an empty text key", plaintext: rawMap(t, with("", 1, cborNull, 2)...), wantErr: true},
		{name: "method missing", plaintext: rawMap(t, "path", "/"), wantErr: true},
		{name: "path missing", plaintext: rawMap(t, "method", "GET"), wantErr: true},
		{name: "method as bytes", plaintext: rawMap(t, "method", []byte("GET"), "path", "/"), wantErr: true},
		{name: "method null", plaintext: rawMap(t, "method", cborNull, "path", "/"), wantErr: true},
		{name: "method tagged", plaintext: rawMap(t, "method", cbor.Tag{Number: 32, Content: "GET"}, "path", "/"), wantErr: true},
		{name: "headers null", plaintext: rawMap(t, with("headers", cborNull)...), wantErr: true},
		{name: "headers as a map", plaintext: rawMap(t, with("headers", map[string]string{"a": "b"})...), wantErr: true},
		{name: "header null", plaintext: rawMap(t, with("headers", []any{cborNull})...), wantErr: true},
		{name: "header of three items", plaintext: rawMap(t, with("headers", [][]string{{"a", "b", "c"}})...), wantErr: true},
		{name: "header value as bytes", plaintext: rawMap(t, with("headers", []any{[]any{"a", []byte("b")}})...), wantErr: true},
		{name: "body as text", plaintext: rawMap(t, with("body", "text")...), wantErr: true},
		{name: "body null", plaintext: rawMap(t, with("body", cborNull)...), wantErr: true},
		{name: "no route digests", plaintext: rawMap(t, with("expect_route", [][]byte{})...), wantErr: true},
		{name: "nine route digests", plaintext: rawMap(t, with("expect_route", nineBytes)...), wantErr: true},
		{name: "short route digest", plaintext: rawMap(t, with("expect_route", [][]byte{digest32[:31]})...), wantErr: true},
		{name: "route digest as text", plaintext: rawMap(t, with("expect_route", []string{string(digest32)})...), wantErr: true},
		{name: "no router digests", plaintext: rawMap(t, with("expect_router", [][]byte{})...), wantErr: true},
		{name: "router digest null", plaintext: rawMap(t, with("expect_router", []any{cborNull})...), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeRequest(tt.plaintext)
			if tt.wantErr != errors.Is(err, ErrMalformedEnvelope) || (!tt.wantErr && err != nil) {
				t.Fatalf("DecodeRequest(%x) = %v, want malformed %t", tt.plaintext, err, tt.wantErr)
			}
		})
	}
}

func TestDecodeResponseHead(t *testing.T) {
	tests := []struct {
		name        string
		plaintext   []byte
		final       bool
		wantRefusal string // the refusal's code, when one is wanted
		wantErr     bool
	}{
		{name: "head", plaintext: rawMap(t, "status", 200, "headers", [][]string{{"a", "b"}})},
		{name: "head only", plaintext: rawMap(t, "status", 204), final: true},
		{name: "unknown member", plaintext: rawMap(t, "status", 200, "trailer", 1)},
		{name: "refusal", plaintext: rawMap(t, "status", 400, "error", "request_replayed"), final: true, wantRefusal: "request_replayed"},
		{name: "unknown refusal", plaintext: rawMap(t, "status", 418, "error", "future"), final: true, wantRefusal: "future"},
		{name: "clock skew", plaintext: rawMap(t, "status", 400, "error", "clock_skew", "time", 5), final: true, wantRefusal: "clock_skew"},
		{name: "error in a non-final frame 0", plaintext: rawMap(t, "status", 400, "error", "request_replayed"), wantErr: true},
		{name: "refusal with headers", plaintext: rawMap(t, "status", 400, "error", "x", "headers", []any{}), final: true, wantErr: true},
		{name: "empty error", plaintext: rawMap(t, "status", 400, "error", ""), final: true, wantErr: true},
		{name: "tagged status key after its text twin", plaintext: rawMap(t, "status", 200, cbor.Tag{Number: 32, Content: "status"}, 500), wantErr: true},
		{name: "error as bytes", plaintext: rawMap(t, "status", 400, "error", []byte("x")), final: true, wantErr: true},
		{name: "clock skew without time", plaintext: rawMap(t, "status", 400, "error", "clock_skew"), final: true, wantErr: true},
		{name: "time as text", plaintext: rawMap(t, "status", 400, "error", "clock_skew", "time", "5"), final: true, wantErr: true},
		{name: "route change without digest", plaintext: rawMap(t, "status", 503, "error", "route_digest_changed"), final: true, wantErr: true},
		{name: "route change with a short digest", plaintext: rawMap(t, "status", 503, "error", "route_digest_changed", "route_digest", digest32[:31]), final: true, wantErr: true},
		{name: "router change without certificate", plaintext: rawMap(t, "status", 503, "error", "router_digest_changed"), final: true, wantErr: true},
		{name: "router change with a byte certificate", plaintext: rawMap(t, "status", 503, "error", "router_digest_changed", "ta_cert_pem", []byte("pem")), final: true, wantErr: true},
		{name: "status missing", plaintext: rawMap(t, "headers", []any{}), wantErr: true},
		{name: "status negative", plaintext: rawMap(t, "status", -1), wantErr: true},
		{name: "status as text", plaintext: rawMap(t, "status", "200"), wantErr: true},
		{name: "status beyond int32", plaintext: rawMap(t, "status", uint64(1)<<31), wantErr: true},
		{name: "lowest status", plaintext: rawMap(t, "status", 100)},
		{name: "highest status", plaintext: rawMap(t, "status", 999)},
		{name: "status below 100", plaintext: rawMap(t, "status", 99), wantErr: true},
		{name: "status above 999", plaintext: rawMap(t, "status", 1000), wantErr: true},
		{name: "head only with status 0", plaintext: rawMap(t, "status", 0), final: true, wantErr: true},
		{name: "duplicated status", plaintext: rawMap(t, "status", 200, "status", 200), wantErr: true},
		{name: "null key", plaintext: rawMap(t, "status", 200, cborNull, 1), wantErr: true},
		{name: "tagged status key", plaintext: rawMap(t, cbor.Tag{Number: 32, Content: "status"}, 200), wantErr: true},
		{name: "tagged error key", plaintext: rawMap(t, "status", 400, cbor.Tag{Number: 32, Content: "error"}, "x"), final: true, wantErr: true},
		{name: "header null", plaintext: rawMap(t, "status", 200, "headers", []any{cborNull}), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decodeResponseHead(tt.plaintext, tt.final)
			var refusal *RefusalError
			switch {
			case tt.wantRefusal != "":
				if !errors.As(err, &refusal) || refusal.Code != tt.wantRefusal {
					t.Fatalf("decodeResponseHead(%x, %t) = %v, want refusal %s", tt.plaintext, tt.final, err, tt.wantRefusal)
				}
			case tt.wantErr != errors.Is(err, ErrMalformedEnvelope) || (!tt.wantErr && err != nil):
				t.Fatalf("decodeResponseHead(%x, %t) = %v, want malformed %t", tt.plaintext, tt.final, err, tt.wantErr)
			}
		})
	}
}

func TestRefusalRoundTrip(t *testing.T) {
	server, holder := sessionPair(t)
	refusals := []types.TunnelRefusal{
		{Status: 400, Code: types.ErrorCodeChannelError},
		{Status: 401, Code: types.ErrorCodeChannelError},
		{Status: 400, Code: types.ErrorCodeRequestReplayed},
		{Status: 400, Code: types.ErrorCodeRequestExpired},
		{Status: 400, Code: types.ErrorCodeClockSkew, Time: 1767225600},
		{Status: 503, Code: types.ErrorCodeTunnelBusy},
		{Status: 503, Code: types.ErrorCodeRouteDigestChanged, RouteDigest: digest32},
		{Status: 503, Code: types.ErrorCodeRouterDigestChanged, TACertPEM: "leaf and CA"},
	}
	for _, want := range refusals {
		t.Run(want.Code, func(t *testing.T) {
			sealed, err := holder.SealRequest(nil)
			if err != nil {
				t.Fatal(err)
			}
			var wire bytes.Buffer
			rw, err := server.NewResponseWriter(&wire, openedRequest(sealed))
			if err != nil {
				t.Fatal(err)
			}
			if err := rw.WriteRefusal(want); err != nil {
				t.Fatal(err)
			}
			if _, frames := splitFrames(t, wire.Bytes()); len(frames) != 1 || frames[0][0] != frameFinal {
				t.Fatalf("WriteRefusal wrote %d frames, want one final frame", len(frames))
			}
			_, body, err := sealed.OpenResponse(bytes.NewReader(wire.Bytes()))
			var refusal *RefusalError
			if !errors.As(err, &refusal) || !reflect.DeepEqual(refusal.TunnelRefusal, want) || body != nil {
				t.Fatalf("OpenResponse = %v, body %v, want refusal %+v and no body", err, body, want)
			}
		})
	}
}

func TestWriteRefusalRejectsIncompleteRefusals(t *testing.T) {
	server, _ := sessionPair(t)
	tests := []struct {
		name    string
		refusal types.TunnelRefusal
	}{
		{name: "no code", refusal: types.TunnelRefusal{Status: 400}},
		{name: "clock skew without time", refusal: types.TunnelRefusal{Status: 400, Code: types.ErrorCodeClockSkew}},
		{name: "route change without digest", refusal: types.TunnelRefusal{Status: 503, Code: types.ErrorCodeRouteDigestChanged}},
		{name: "router change without certificate", refusal: types.TunnelRefusal{Status: 503, Code: types.ErrorCodeRouterDigestChanged}},
		{name: "negative status", refusal: types.TunnelRefusal{Status: -1, Code: types.ErrorCodeTunnelBusy}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var wire bytes.Buffer
			rw, err := server.NewResponseWriter(&wire, OpenedRequest{ID: RequestID{1}})
			if err != nil {
				t.Fatal(err)
			}
			if err := rw.WriteRefusal(tt.refusal); err == nil || wire.Len() != 0 {
				t.Fatalf("WriteRefusal(%+v) = %v and %d bytes, want an error and nothing written", tt.refusal, err, wire.Len())
			}
		})
	}
}

// TestHeadWithErrorIsNotARefusal: a frame 0 that carries error but is not
// final is rejected, so a server cannot make a refusal look like a response
// with a body, or the reverse.
func TestHeadWithErrorIsNotARefusal(t *testing.T) {
	server, holder := sessionPair(t)
	sealed, err := holder.SealRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	rw, err := server.NewResponseWriter(&wire, openedRequest(sealed))
	if err != nil {
		t.Fatal(err)
	}
	if err := rw.writeFrame(rw.responseID[:], rawMap(t, "status", 400, "error", "request_replayed"), frameMore); err != nil {
		t.Fatal(err)
	}
	if err := rw.Finish(); err != nil {
		t.Fatal(err)
	}
	var refusal *RefusalError
	if _, _, err := readResponse(sealed, wire.Bytes()); !errors.Is(err, ErrMalformedEnvelope) || errors.As(err, &refusal) {
		t.Fatalf("readResponse(non-final frame 0 with error) = %v, want %v", err, ErrMalformedEnvelope)
	}
}
