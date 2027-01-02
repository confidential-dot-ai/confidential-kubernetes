package attestv2

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"reflect"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

// ErrTooLarge reports a request or bundle over its size cap.
var ErrTooLarge = errors.New("attest document exceeds its size cap")

var errNotExact = errors.New("attest document does not match its type exactly")

// INVARIANT: strings are written in their shortest form, so a value that decodes
// exactly never encodes longer than its input.
var encodeOptions = jsonv2.JoinOptions(json.DefaultOptionsV1(),
	jsontext.EscapeForHTML(false), jsontext.EscapeForJS(false), jsontext.PreserveRawStrings(false))

type (
	// B64 is padded standard base64 of at least 1 byte.
	B64 []byte
	// Signature is unpadded base64url of 8 to 104 bytes: the schema's 11 to 139 characters.
	Signature []byte
	// Token32 is a 32-byte nonce or leaf hash in unpadded base64url.
	Token32 [32]byte
	// XWingEK is an X-Wing encapsulation key in unpadded base64url.
	XWingEK [1216]byte
	// XWingCT is an X-Wing ciphertext in unpadded base64url.
	XWingCT [1120]byte
	// SessionID is a pq session ID in unpadded base64url.
	SessionID [16]byte
	// Digest is a SHA-256 digest in lowercase hex.
	Digest [32]byte
)

var (
	b64    = base64.StdEncoding.Strict()
	b64url = base64.RawURLEncoding.Strict()
)

func (v B64) MarshalText() ([]byte, error) { return encodeBase64(b64, v) }
func (v *B64) UnmarshalText(s []byte) error {
	return decodeBase64(b64, s, (*[]byte)(v), 1, math.MaxInt)
}
func (v Signature) MarshalText() ([]byte, error) { return encodeBase64(b64url, v) }
func (v *Signature) UnmarshalText(s []byte) error {
	return decodeBase64(b64url, s, (*[]byte)(v), 8, 104)
}
func (v Token32) MarshalText() ([]byte, error)    { return encodeBase64(b64url, v[:]) }
func (v *Token32) UnmarshalText(s []byte) error   { return decodeFixed(s, v[:]) }
func (v XWingEK) MarshalText() ([]byte, error)    { return encodeBase64(b64url, v[:]) }
func (v *XWingEK) UnmarshalText(s []byte) error   { return decodeFixed(s, v[:]) }
func (v XWingCT) MarshalText() ([]byte, error)    { return encodeBase64(b64url, v[:]) }
func (v *XWingCT) UnmarshalText(s []byte) error   { return decodeFixed(s, v[:]) }
func (v SessionID) MarshalText() ([]byte, error)  { return encodeBase64(b64url, v[:]) }
func (v *SessionID) UnmarshalText(s []byte) error { return decodeFixed(s, v[:]) }
func (v Digest) MarshalText() ([]byte, error)     { return []byte(hex.EncodeToString(v[:])), nil }
func (v *Digest) UnmarshalText(s []byte) error    { return decodeLowerHex(s, v[:]) }

func encodeBase64(enc *base64.Encoding, b []byte) ([]byte, error) {
	return []byte(enc.EncodeToString(b)), nil
}

// decodeBase64 refuses line breaks, which the base64 package skips.
func decodeBase64(enc *base64.Encoding, s []byte, dst *[]byte, minSize, maxSize int) error {
	if bytes.ContainsAny(s, "\r\n") {
		return errors.New("base64 value must not contain line breaks")
	}
	b := make([]byte, enc.DecodedLen(len(s)))
	n, err := enc.Decode(b, s)
	if err != nil {
		return err
	}
	if n < minSize || n > maxSize {
		return fmt.Errorf("base64 value must decode to %d to %d bytes", minSize, maxSize)
	}
	*dst = b[:n]
	return nil
}

// decodeFixed checks the encoded length first, so oversized input is never decoded.
func decodeFixed(s []byte, dst []byte) error {
	if len(s) != b64url.EncodedLen(len(dst)) {
		return fmt.Errorf("base64url value must be %d characters", b64url.EncodedLen(len(dst)))
	}
	var b []byte
	if err := decodeBase64(b64url, s, &b, len(dst), len(dst)); err != nil {
		return err
	}
	copy(dst, b)
	return nil
}

func decodeLowerHex(s []byte, dst []byte) error {
	if len(s) == hex.EncodedLen(len(dst)) && !bytes.ContainsAny(s, "ABCDEF") {
		b := make([]byte, len(dst))
		if _, err := hex.Decode(b, s); err == nil {
			copy(dst, b)
			return nil
		}
	}
	return fmt.Errorf("digest must be %d lowercase hex characters", hex.EncodedLen(len(dst)))
}

type validated interface{ validate() error }

// decodeExact checks the size cap before parsing, decodes raw with strictjson,
// requires the decoded value to encode back to the same JSON value, then
// validates it. The round trip refuses absent, null, empty optional and
// case-variant fields, which strictjson accepts. A decode or round-trip failure
// returns errNotExact, whose text quotes no input.
func decodeExact[T validated](raw []byte, maxBytes int) (T, error) {
	var v T
	if len(raw) > maxBytes {
		return v, ErrTooLarge
	}
	if err := strictjson.Unmarshal(raw, &v); err != nil {
		return v, errNotExact
	}
	encoded := cappedBuffer{max: len(raw)}
	if err := jsonv2.MarshalWrite(&encoded, v, encodeOptions); err != nil || !sameJSON(raw, encoded.Bytes()) {
		return v, errNotExact
	}
	return v, v.validate()
}

// cappedBuffer refuses a write that would take it past max bytes.
type cappedBuffer struct {
	bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.max-b.Len() {
		return 0, ErrTooLarge
	}
	return b.Buffer.Write(p)
}

// sameJSON compares numbers as literals, so 1 and 1.0 differ.
func sameJSON(a, b []byte) bool {
	va, errA := decodeAny(a)
	vb, errB := decodeAny(b)
	return errA == nil && errB == nil && reflect.DeepEqual(va, vb)
}

func decodeAny(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}

func require(ok bool, msg string) error {
	if ok {
		return nil
	}
	return errors.New(msg)
}
