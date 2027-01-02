// Package canary finds planted values in a response and in the layers Scan
// decodes from it. A canary is a token planted in a private string field.
package canary

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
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
		forms: [][]byte{[]byte(token)},
	}, nil
}

func (c Canary) occursIn(data []byte) bool {
	for _, form := range c.forms {
		if bytes.Contains(data, form) {
			return true
		}
	}
	return false
}
