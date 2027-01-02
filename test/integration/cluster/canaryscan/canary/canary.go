// Package canary finds planted values in a response and in the layers Scan
// decodes from it. A canary is a token planted in a private string field, or
// an address from a documentation range planted in a private IP or CIDR field.
package canary

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

const tokenPrefix = "canary-"

var tokenShape = regexp.MustCompile(`^canary-[0-9a-f]{32}$`)

var documentationRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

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

// New returns the canary for value planted in field. The value is a Token or
// an IP address in a documentation range, in canonical form.
func New(field, value string) (Canary, error) {
	if addr, err := netip.ParseAddr(value); err == nil && addr.String() == value {
		return newAddress(field, addr)
	}
	if !tokenShape.MatchString(value) {
		return Canary{}, fmt.Errorf("canary for %s is neither a token nor an IP address in canonical form", field)
	}
	return Canary{
		Field: field,
		forms: textForms([]byte(value)),
	}, nil
}

// newAddress leaves out aligned base64 of the 4-byte form: its few characters
// occur by chance.
func newAddress(field string, addr netip.Addr) (Canary, error) {
	if !isDocumentationAddress(addr) {
		return Canary{}, fmt.Errorf("canary for %s is an address outside the documentation ranges", field)
	}
	as16 := addr.As16()
	forms := append(textForms([]byte(addr.String())), withHex(as16[:])...)
	forms = append(forms, alignedBase64Forms(as16[:])...)
	if addr.Is4() {
		as4 := addr.As4()
		forms = append(forms, withHex(as4[:])...)
	}
	return Canary{
		Field: field,
		forms: forms,
	}, nil
}

func isDocumentationAddress(addr netip.Addr) bool {
	for _, documentation := range documentationRanges {
		if documentation.Contains(addr) {
			return true
		}
	}
	return false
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
