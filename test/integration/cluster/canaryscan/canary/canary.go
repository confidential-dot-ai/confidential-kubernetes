// Package canary finds planted values in a response and in the layers Scan
// decodes from it. A canary is a token planted in a private string field.
package canary

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

const tokenPrefix = "canary-"

var tokenShape = regexp.MustCompile(`^canary-[0-9a-f]{32}$`)

// Canary is the value planted in one private field.
type Canary struct {
	Field string
	forms [][]byte
}

// Token returns a fresh token: a fixed prefix and 16 random bytes in lowercase hex.
func Token() (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return tokenPrefix + hex.EncodeToString(random), nil
}

// New returns the canary for token planted in field.
func New(field, token string) (Canary, error) {
	if !tokenShape.MatchString(token) {
		return Canary{}, fmt.Errorf("canary for %s is not a token", field)
	}
	return Canary{
		Field: field,
		forms: textForms([]byte(token)),
	}, nil
}

func textForms(text []byte) [][]byte {
	return append(withHex(text), alignedBase64Forms(text)...)
}

// withHex returns data and its hex in lowercase and in uppercase.
func withHex(data []byte) [][]byte {
	lower := hex.EncodeToString(data)
	return [][]byte{data, []byte(lower), []byte(strings.ToUpper(lower))}
}

// alignedBase64Forms returns the base64 forms of data at each byte alignment
// in both alphabets, so data is found inside a base64 run that does not decode.
func alignedBase64Forms(data []byte) [][]byte {
	var forms [][]byte
	for offset := range 3 {
		forms = append(forms, alignedBase64(base64.StdEncoding, data, offset))
		forms = append(forms, alignedBase64(base64.URLEncoding, data, offset))
	}
	return forms
}

// alignedBase64 returns the characters of the encoding of data, starting offset
// bytes into a stream, that depend on data alone.
func alignedBase64(encoding *base64.Encoding, data []byte, offset int) []byte {
	encoded := encoding.EncodeToString(append(make([]byte, offset), data...))
	// first is the first character with no bit of the offset bytes, and last
	// ends the last character whose bits are all data.
	first := (offset*8 + 5) / 6
	last := (offset + len(data)) * 8 / 6
	return []byte(encoded[first:last])
}

func (c Canary) occursIn(data []byte) bool {
	for _, form := range c.forms {
		if bytes.Contains(data, form) {
			return true
		}
	}
	return false
}
