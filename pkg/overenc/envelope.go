package overenc

import (
	"bytes"
	"errors"
	"fmt"
	"math"

	"github.com/fxamacker/cbor/v2"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// ErrMalformedEnvelope: an authenticated plaintext is not a well-formed
// envelope. It is a definite-length CBOR map with text keys, none repeated,
// whose known members have their listed types; unknown members are ignored.
var ErrMalformedEnvelope = errors.New("overenc: malformed tunnel envelope")

const (
	maxExpectedDigests = 8
	routeDigestBytes   = 32
)

// CBOR major types the envelope members use.
const (
	cborUint  = 0
	cborBytes = 2
	cborText  = 3
	cborArray = 4
	cborMap   = 5
)

var (
	envelopeDecoder = must(cbor.DecOptions{
		DupMapKey:   cbor.DupMapKeyEnforcedAPF,
		IndefLength: cbor.IndefLengthForbidden,
	}.DecMode())
	// NilContainerAsEmpty encodes a nil expect_router entry, the empty
	// router digest, as an empty byte string rather than null.
	envelopeEncoder = must(cbor.EncOptions{
		IndefLength:   cbor.IndefLengthForbidden,
		NilContainers: cbor.NilContainerAsEmpty,
	}.EncMode())
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// RefusalError is a sealed refusal: the service authenticated the request and
// refused it. It is distinct from every transport and format error.
type RefusalError struct {
	types.TunnelRefusal
}

func (e *RefusalError) Error() string {
	return fmt.Sprintf("overenc: tunnel request refused: %d %s", e.Status, e.Code)
}

// EncodeRequest encodes the plaintext of a tunnel request. It refuses what
// [DecodeRequest] would refuse.
func EncodeRequest(req types.TunnelRequest) ([]byte, error) {
	plaintext, err := envelopeEncoder.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("overenc: encode tunnel request: %w", err)
	}
	if _, err := DecodeRequest(plaintext); err != nil {
		return nil, err
	}
	return plaintext, nil
}

// DecodeRequest decodes the plaintext of an opened tunnel request, failing
// with [ErrMalformedEnvelope].
func DecodeRequest(plaintext []byte) (types.TunnelRequest, error) {
	m, err := decodeMap(plaintext)
	if err != nil {
		return types.TunnelRequest{}, err
	}
	var req types.TunnelRequest
	if err := m.required("method", cborText, &req.Method); err != nil {
		return types.TunnelRequest{}, err
	}
	if err := m.required("path", cborText, &req.Path); err != nil {
		return types.TunnelRequest{}, err
	}
	if req.Headers, err = m.headers(); err != nil {
		return types.TunnelRequest{}, err
	}
	if _, err := m.optional("body", cborBytes, &req.Body); err != nil {
		return types.TunnelRequest{}, err
	}
	if req.ExpectRoute, err = m.digests("expect_route", routeDigestBytes); err != nil {
		return types.TunnelRequest{}, err
	}
	if req.ExpectRouter, err = m.digests("expect_router", -1); err != nil {
		return types.TunnelRequest{}, err
	}
	return req, nil
}

// encodeResponseHead encodes frame 0 of a response, a head or a refusal, and
// checks it decodes as the holder will decode it.
func encodeResponseHead(head any, final bool) ([]byte, error) {
	plaintext, err := envelopeEncoder.Marshal(head)
	if err != nil {
		return nil, fmt.Errorf("overenc: encode response head: %w", err)
	}
	if _, err := decodeResponseHead(plaintext, final); err != nil {
		var refusal *RefusalError
		if !errors.As(err, &refusal) {
			return nil, err
		}
	}
	return plaintext, nil
}

// decodeResponseHead decodes frame 0 of a response. A final frame 0 with an
// error member is a refusal, returned as a [*RefusalError]; any other frame 0
// with one is malformed.
func decodeResponseHead(plaintext []byte, final bool) (types.TunnelResponseHead, error) {
	m, err := decodeMap(plaintext)
	if err != nil {
		return types.TunnelResponseHead{}, err
	}
	status, err := m.status()
	if err != nil {
		return types.TunnelResponseHead{}, err
	}
	if _, ok := m["error"]; ok {
		return types.TunnelResponseHead{}, m.refusal(status, final)
	}
	if !isHTTPStatus(status) {
		return types.TunnelResponseHead{}, fmt.Errorf("%w: response status %d", ErrMalformedEnvelope, status)
	}
	headers, err := m.headers()
	if err != nil {
		return types.TunnelResponseHead{}, err
	}
	return types.TunnelResponseHead{Status: status, Headers: headers}, nil
}

// isHTTPStatus reports whether status has three digits, as an HTTP status does.
func isHTTPStatus(status int) bool {
	return status >= 100 && status <= 999
}

// envelopeMap keeps members raw for per-member checks: unmarshalling into the
// cbor-tagged types accepts a missing or null member as the zero value.
type envelopeMap map[string]cbor.RawMessage

func decodeMap(plaintext []byte) (envelopeMap, error) {
	if len(plaintext) == 0 || plaintext[0]>>5 != cborMap {
		return nil, fmt.Errorf("%w: not a CBOR map", ErrMalformedEnvelope)
	}
	var m envelopeMap
	if err := envelopeDecoder.Unmarshal(plaintext, &m); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedEnvelope, err)
	}
	if err := checkTextKeys(plaintext, len(m)); err != nil {
		return nil, err
	}
	return m, nil
}

// checkTextKeys refuses a map key that is not a text string: the CBOR library
// decodes a null or undefined key as "" and strips a tag from a tagged one.
// plaintext is a well-formed, definite-length map of n pairs.
func checkTextKeys(plaintext []byte, n int) error {
	header := 1
	if ai := plaintext[0] & 0x1f; ai >= 24 {
		header += 1 << (ai - 24)
	}
	dec := envelopeDecoder.NewDecoder(bytes.NewReader(plaintext[header:]))
	for range n {
		var key, value cbor.RawMessage
		if err := dec.Decode(&key); err != nil {
			return fmt.Errorf("%w: %w", ErrMalformedEnvelope, err)
		}
		if got := key[0] >> 5; got != cborText {
			return fmt.Errorf("%w: map key has CBOR major type %d, want %d", ErrMalformedEnvelope, got, cborText)
		}
		if err := dec.Decode(&value); err != nil {
			return fmt.Errorf("%w: %w", ErrMalformedEnvelope, err)
		}
	}
	return nil
}

func (m envelopeMap) required(name string, major byte, v any) error {
	present, err := m.optional(name, major, v)
	if err == nil && !present {
		err = fmt.Errorf("%w: %s missing", ErrMalformedEnvelope, name)
	}
	return err
}

func (m envelopeMap) optional(name string, major byte, v any) (present bool, err error) {
	raw, ok := m[name]
	if !ok {
		return false, nil
	}
	return true, decodeAs(name, raw, major, v)
}

// decodeAs decodes raw into v only if raw has the major type: the CBOR library
// alone would also take null, undefined or a tag in its place.
func decodeAs(what string, raw cbor.RawMessage, major byte, v any) error {
	if got := raw[0] >> 5; got != major {
		return fmt.Errorf("%w: %s has CBOR major type %d, want %d", ErrMalformedEnvelope, what, got, major)
	}
	if err := envelopeDecoder.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrMalformedEnvelope, what, err)
	}
	return nil
}

func (m envelopeMap) status() (int, error) {
	var status uint64
	if err := m.required("status", cborUint, &status); err != nil {
		return 0, err
	}
	if status > math.MaxInt32 {
		return 0, fmt.Errorf("%w: status %d", ErrMalformedEnvelope, status)
	}
	return int(status), nil
}

func (m envelopeMap) headers() ([]types.HeaderField, error) {
	var pairs []cbor.RawMessage
	if _, err := m.optional("headers", cborArray, &pairs); err != nil {
		return nil, err
	}
	if len(pairs) == 0 {
		return nil, nil
	}
	headers := make([]types.HeaderField, len(pairs))
	for i, raw := range pairs {
		what := fmt.Sprintf("headers[%d]", i)
		var pair []cbor.RawMessage
		if err := decodeAs(what, raw, cborArray, &pair); err != nil {
			return nil, err
		}
		if len(pair) != 2 {
			return nil, fmt.Errorf("%w: %s has %d items, want 2", ErrMalformedEnvelope, what, len(pair))
		}
		if err := decodeAs(what, pair[0], cborText, &headers[i].Name); err != nil {
			return nil, err
		}
		if err := decodeAs(what, pair[1], cborText, &headers[i].Value); err != nil {
			return nil, err
		}
	}
	return headers, nil
}

// digests decodes an expected-digest list: absent, or 1 to 8 byte strings of
// size bytes each (any size when size < 0).
func (m envelopeMap) digests(name string, size int) ([][]byte, error) {
	var items []cbor.RawMessage
	present, err := m.optional(name, cborArray, &items)
	if err != nil || !present {
		return nil, err
	}
	if len(items) < 1 || len(items) > maxExpectedDigests {
		return nil, fmt.Errorf("%w: %s has %d digests, want 1 to %d", ErrMalformedEnvelope, name, len(items), maxExpectedDigests)
	}
	digests := make([][]byte, len(items))
	for i, raw := range items {
		what := fmt.Sprintf("%s[%d]", name, i)
		if err := decodeAs(what, raw, cborBytes, &digests[i]); err != nil {
			return nil, err
		}
		if digests[i] == nil {
			digests[i] = []byte{}
		}
		if size >= 0 && len(digests[i]) != size {
			return nil, fmt.Errorf("%w: %s is %d bytes, want %d", ErrMalformedEnvelope, what, len(digests[i]), size)
		}
	}
	return digests, nil
}

// refusal decodes the members of a refusal and returns it as a
// [*RefusalError], or the reason it is malformed.
func (m envelopeMap) refusal(status int, final bool) error {
	if !final {
		return fmt.Errorf("%w: error member in a response that is not a refusal", ErrMalformedEnvelope)
	}
	if _, ok := m["headers"]; ok {
		return fmt.Errorf("%w: refusal with headers", ErrMalformedEnvelope)
	}
	refusal := &RefusalError{types.TunnelRefusal{Status: status}}
	if err := m.required("error", cborText, &refusal.Code); err != nil {
		return err
	}
	hasTime, err := m.optional("time", cborUint, &refusal.Time)
	if err != nil {
		return err
	}
	hasRoute, err := m.optional("route_digest", cborBytes, &refusal.RouteDigest)
	if err != nil {
		return err
	}
	hasCert, err := m.optional("ta_cert_pem", cborText, &refusal.TACertPEM)
	if err != nil {
		return err
	}
	switch {
	case refusal.Code == "":
		return fmt.Errorf("%w: refusal with an empty error", ErrMalformedEnvelope)
	case refusal.Code == types.ErrorCodeClockSkew && !hasTime:
		return fmt.Errorf("%w: %s refusal without time", ErrMalformedEnvelope, refusal.Code)
	case refusal.Code == types.ErrorCodeRouteDigestChanged && (!hasRoute || len(refusal.RouteDigest) != routeDigestBytes):
		return fmt.Errorf("%w: %s refusal without a %d-byte route_digest", ErrMalformedEnvelope, refusal.Code, routeDigestBytes)
	case refusal.Code == types.ErrorCodeRouterDigestChanged && (!hasCert || refusal.TACertPEM == ""):
		return fmt.Errorf("%w: %s refusal without ta_cert_pem", ErrMalformedEnvelope, refusal.Code)
	}
	return refusal
}
