// Head stamp: the Trust Authority's policy log head when it issued a named
// leaf in a cluster with a replica set (docs/certificate-extensions.md, "Head
// stamp"). Like the other stamps, the mesh CA signature vouches for it, never
// the hardware evidence.

package armtls

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
)

// OIDHeadStamp identifies the head-stamp extension:
//
//	1.3.6.1.4.1.66378.1.12 - head stamp extension
var OIDHeadStamp = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 66378, 1, 12}

// HeadStamp is a policy log head: the seq and hash of its newest entry.
type HeadStamp struct {
	Seq  uint64
	Hash [sha256.Size]byte
}

// headStampASN1 is the DER encoding:
//
//	HeadStamp ::= SEQUENCE {
//	    seq  INTEGER,           -- 0..2^64-1
//	    hash OCTET STRING (32)  -- the entry hash
//	}
type headStampASN1 struct {
	Seq  *big.Int
	Hash []byte
}

// MarshalHeadStampExtension encodes h as the non-critical head-stamp
// extension.
func MarshalHeadStampExtension(h HeadStamp) (pkix.Extension, error) {
	value, err := asn1.Marshal(headStampASN1{Seq: new(big.Int).SetUint64(h.Seq), Hash: h.Hash[:]})
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("armtls: marshal head stamp: %w", err)
	}
	return pkix.Extension{Id: OIDHeadStamp, Value: value}, nil
}

// UnmarshalHeadStamp decodes a DER-encoded head-stamp extension value,
// requiring the one canonical encoding: minimal DER, no trailing bytes or
// fields, byte-exact against re-encoding.
func UnmarshalHeadStamp(der []byte) (HeadStamp, error) {
	var raw headStampASN1
	rest, err := asn1.Unmarshal(der, &raw)
	if err != nil {
		return HeadStamp{}, fmt.Errorf("armtls: unmarshal head stamp: %w", err)
	}
	if len(rest) > 0 {
		return HeadStamp{}, fmt.Errorf("armtls: %d trailing bytes after head-stamp extension", len(rest))
	}
	if !raw.Seq.IsUint64() {
		return HeadStamp{}, fmt.Errorf("armtls: head-stamp seq %s is outside 0..2^64-1", raw.Seq)
	}
	if len(raw.Hash) != sha256.Size {
		return HeadStamp{}, fmt.Errorf("armtls: head-stamp hash must be %d bytes, got %d", sha256.Size, len(raw.Hash))
	}
	reencoded, err := asn1.Marshal(raw)
	if err != nil {
		return HeadStamp{}, fmt.Errorf("armtls: re-encode head stamp: %w", err)
	}
	if !bytes.Equal(reencoded, der) {
		return HeadStamp{}, fmt.Errorf("armtls: head-stamp extension is not the canonical encoding (%d bytes, canonical is %d)", len(der), len(reencoded))
	}
	return HeadStamp{Seq: raw.Seq.Uint64(), Hash: [sha256.Size]byte(raw.Hash)}, nil
}

// HeadStampFromCert returns the certificate's head stamp, and false when the
// certificate carries none. A present but malformed, critical or duplicated
// extension is an error, never absence. The caller must have verified cert
// against the mesh CA first: on a self-issued leaf the stamp is whatever the
// peer chose.
func HeadStampFromCert(cert *x509.Certificate) (HeadStamp, bool, error) {
	var (
		found HeadStamp
		ok    bool
	)
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(OIDHeadStamp) {
			continue
		}
		if ok {
			return HeadStamp{}, false, fmt.Errorf("armtls: certificate carries more than one head-stamp extension")
		}
		if ext.Critical {
			return HeadStamp{}, false, fmt.Errorf("armtls: head-stamp extension is marked critical")
		}
		h, err := UnmarshalHeadStamp(ext.Value)
		if err != nil {
			return HeadStamp{}, false, err
		}
		found, ok = h, true
	}
	return found, ok, nil
}
