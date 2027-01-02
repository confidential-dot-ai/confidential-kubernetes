// Package jcs produces and checks RFC 8785 canonical JSON (JCS), limited to
// integer numbers: every number must be an integer from -(2^53-1) to 2^53-1
// written without a fraction or an exponent, and -0 is refused.
package jcs

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"unicode/utf16"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

const maxSafeInteger = 1<<53 - 1

// ErrNotCanonical reports valid JSON whose bytes differ from its canonical form.
var ErrNotCanonical = errors.New("JSON is not in canonical form")

// ErrNotExact reports canonical JSON that does not decode to exactly the target value.
var ErrNotExact = errors.New("JSON document does not match the target type exactly")

// ErrTooLarge reports a document over the caller's size cap.
var ErrTooLarge = errors.New("JSON document exceeds the size cap")

var errNotSafeInteger = errors.New("JSON number must be an integer from -(2^53-1) to 2^53-1 and not -0")

var shortEscapes = map[rune]string{
	'"':  `\"`,
	'\\': `\\`,
	'\b': `\b`,
	'\f': `\f`,
	'\n': `\n`,
	'\r': `\r`,
	'\t': `\t`,
}

// Canonicalize returns the canonical bytes of raw, and refuses any text strictjson.Validate refuses.
func Canonicalize(raw []byte) ([]byte, error) {
	value, err := parseStrict(raw)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := writeValue(&out, value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// RequireCanonical returns the Canonicalize error, or ErrNotCanonical when raw differs from its canonical form.
func RequireCanonical(raw []byte) error {
	canonical, err := Canonicalize(raw)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, canonical) {
		return ErrNotCanonical
	}
	return nil
}

// INVARIANT: strings are written in their shortest form, so an encoding is never longer
// than its canonical form.
var encodeOptions = jsonv2.JoinOptions(json.DefaultOptionsV1(), jsontext.AllowInvalidUTF8(false),
	jsontext.EscapeForHTML(false), jsontext.EscapeForJS(false), jsontext.PreserveRawStrings(false))

// Marshal returns the canonical bytes of v's encoding/json form, and refuses a string that is not valid UTF-8.
func Marshal(v any) ([]byte, error) {
	return marshalWithin(v, math.MaxInt)
}

// MarshalWithin is Marshal, refusing v with ErrTooLarge once its encoding is longer than maxBytes.
func MarshalWithin(v any, maxBytes int) ([]byte, error) {
	return marshalWithin(v, maxBytes)
}

// UnmarshalExact refuses raw longer than maxBytes, requires raw to be canonical, decodes it into out
// with strictjson.Unmarshal, and requires Marshal(out) to equal raw. A field Marshal writes as null
// (a nil pointer, slice, map or interface without omitempty or omitzero) accepts null; callers
// validate out. Errors quote no input.
func UnmarshalExact(raw []byte, maxBytes int, out any) error {
	if len(raw) > maxBytes {
		return ErrTooLarge
	}
	if err := RequireCanonical(raw); err != nil {
		return err
	}
	if err := strictjson.Unmarshal(raw, out); err != nil {
		return ErrNotExact
	}
	encoded, err := marshalWithin(out, len(raw))
	if err != nil || !bytes.Equal(encoded, raw) {
		return ErrNotExact
	}
	return nil
}

// marshalWithin is Marshal, refusing v once its encoding is longer than maxBytes.
func marshalWithin(v any, maxBytes int) ([]byte, error) {
	encoded := cappedBuffer{max: maxBytes}
	if err := jsonv2.MarshalWrite(&encoded, v, encodeOptions); err != nil {
		return nil, err
	}
	return Canonicalize(encoded.Bytes())
}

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

// parseStrict refuses duplicate keys, invalid UTF-8, a byte order mark and
// trailing data, then decodes raw with numbers kept as text.
func parseStrict(raw []byte) (any, error) {
	if err := strictjson.Validate(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

func writeValue(out *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case map[string]any:
		return writeObject(out, v)
	case []any:
		return writeArray(out, v)
	case string:
		writeString(out, v)
	case json.Number:
		return writeInteger(out, v)
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case nil:
		out.WriteString("null")
	default:
		return fmt.Errorf("unexpected JSON value of type %T", v)
	}
	return nil
}

func writeObject(out *bytes.Buffer, object map[string]any) error {
	out.WriteByte('{')
	for i, key := range slices.SortedFunc(maps.Keys(object), compareUTF16) {
		if i > 0 {
			out.WriteByte(',')
		}
		writeString(out, key)
		out.WriteByte(':')
		if err := writeValue(out, object[key]); err != nil {
			return err
		}
	}
	out.WriteByte('}')
	return nil
}

func writeArray(out *bytes.Buffer, array []any) error {
	out.WriteByte('[')
	for i, element := range array {
		if i > 0 {
			out.WriteByte(',')
		}
		if err := writeValue(out, element); err != nil {
			return err
		}
	}
	out.WriteByte(']')
	return nil
}

// INVARIANT: keys are valid UTF-8 (parseStrict), so the rune conversion is lossless.
func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

func writeString(out *bytes.Buffer, s string) {
	out.WriteByte('"')
	for _, r := range s {
		writeStringRune(out, r)
	}
	out.WriteByte('"')
}

func writeStringRune(out *bytes.Buffer, r rune) {
	if escape, ok := shortEscapes[r]; ok {
		out.WriteString(escape)
		return
	}
	if r < 0x20 {
		writeLowercaseUnicodeEscape(out, r)
		return
	}
	out.WriteRune(r)
}

func writeLowercaseUnicodeEscape(out *bytes.Buffer, r rune) {
	fmt.Fprintf(out, `\u%04x`, r)
}

func writeInteger(out *bytes.Buffer, number json.Number) error {
	text := number.String()
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || text == "-0" || n < -maxSafeInteger || n > maxSafeInteger {
		return errNotSafeInteger
	}
	out.WriteString(strconv.FormatInt(n, 10))
	return nil
}
