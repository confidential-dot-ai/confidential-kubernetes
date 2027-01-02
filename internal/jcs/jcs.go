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
	"slices"
	"strconv"
	"unicode/utf16"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

const maxSafeInteger = 1<<53 - 1

// ErrNotCanonical reports valid JSON whose bytes differ from its canonical form.
var ErrNotCanonical = errors.New("JSON is not in canonical form")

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

// Marshal returns the canonical bytes of v's encoding/json form, and refuses a string that is not valid UTF-8.
func Marshal(v any) ([]byte, error) {
	raw, err := jsonv2.Marshal(v, json.DefaultOptionsV1(), jsontext.AllowInvalidUTF8(false))
	if err != nil {
		return nil, err
	}
	return Canonicalize(raw)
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
