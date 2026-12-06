package operatorauth

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"fmt"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/keyset"
)

// KeySetDigestSize is the size of a KeySetDigest result.
const KeySetDigestSize = sha256.Size

// keySetDomain separates the operator-key-set digest preimage from any other
// SHA-256 input. Shared by KeySetDigest and KeySetHash so the two are one
// commitment in two encodings.
const keySetDomain = "c8s-operator-key-set-v1\x00"

// KeySetDigest returns the canonical digest of an operator public-key set
// (docs/armtls.md): keyset.Digest under keySetDomain. Independent of PEM
// formatting, key order, and duplicates, so any faithful copy of the bundle
// digests identically. The empty set is a defined, attestable value ("no keys
// pinned / writes disabled").
//
// KeySetHash is the lowercase-hex form of this digest — the same commitment.
func KeySetDigest(keys []*ecdsa.PublicKey) ([]byte, error) {
	digest, err := keyset.Digest(keySetDomain, keys)
	if err != nil {
		return nil, fmt.Errorf("operator %w", err)
	}
	return digest[:], nil
}
