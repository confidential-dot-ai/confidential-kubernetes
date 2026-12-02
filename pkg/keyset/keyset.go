// Package keyset digests a set of public keys independently of encoding,
// order and duplicates.
package keyset

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"slices"
)

// Digest returns SHA-256 over domain followed by the sorted, deduplicated
// SHA-256 fingerprints of each key's SubjectPublicKeyInfo DER. The domain
// names what the set authorizes, so two roles never share a digest. The empty
// set is a defined value.
func Digest(domain string, keys []*ecdsa.PublicKey) ([sha256.Size]byte, error) {
	fps := make([][]byte, 0, len(keys))
	for i, pub := range keys {
		if pub == nil {
			return [sha256.Size]byte{}, fmt.Errorf("key %d is nil", i)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return [sha256.Size]byte{}, fmt.Errorf("marshal key %d: %w", i, err)
		}
		fp := sha256.Sum256(der)
		fps = append(fps, fp[:])
	}
	slices.SortFunc(fps, bytes.Compare)

	h := sha256.New()
	h.Write([]byte(domain))
	var prev []byte
	for _, fp := range fps {
		if bytes.Equal(fp, prev) {
			continue
		}
		h.Write(fp)
		prev = fp
	}
	return [sha256.Size]byte(h.Sum(nil)), nil
}
