package armtls

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadname"
)

const matchedWorkloadV2Version = 2

// MatchedWorkloadV2 is the version 2 matched-workload stamp: the matched entry
// name, its role, and the digest of the allowlist the match was decided under.
type MatchedWorkloadV2 struct {
	Name            string
	Role            string
	AllowlistDigest [allowlistDigestSize]byte
}

// matchedWorkloadV2ASN1 is the DER encoding:
//
//	MatchedWorkload ::= SEQUENCE {
//	    version          INTEGER,           -- exactly 2
//	    name             IA5String,         -- workload-name grammar
//	    role             IA5String,         -- workload-name grammar
//	    allowlistDigest  OCTET STRING (32)
//	}
type matchedWorkloadV2ASN1 struct {
	Version         int
	Name            string `asn1:"ia5"`
	Role            string `asn1:"ia5"`
	AllowlistDigest []byte
}

// IsRouter reports whether the stamp names the router role; a nil stamp does not.
func (m *MatchedWorkloadV2) IsRouter() bool {
	return m != nil && m.Role == allowlist.RoleRouter
}

func (m *MatchedWorkloadV2) validate() error {
	if !workloadname.Valid(m.Name) {
		return fmt.Errorf("armtls: matched-workload v2 name is outside the workload-name grammar")
	}
	if !workloadname.Valid(m.Role) {
		return fmt.Errorf("armtls: matched-workload v2 role is outside the workload-name grammar")
	}
	return nil
}

// MarshalMatchedWorkloadV2Extension encodes m as the non-critical version 2
// matched-workload extension.
func MarshalMatchedWorkloadV2Extension(m MatchedWorkloadV2) (pkix.Extension, error) {
	if err := m.validate(); err != nil {
		return pkix.Extension{}, err
	}
	value, err := asn1.Marshal(matchedWorkloadV2ASN1{
		Version:         matchedWorkloadV2Version,
		Name:            m.Name,
		Role:            m.Role,
		AllowlistDigest: m.AllowlistDigest[:],
	})
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("armtls: marshal matched workload v2: %w", err)
	}
	return pkix.Extension{
		Id:       OIDMatchedWorkload,
		Critical: false,
		Value:    value,
	}, nil
}

// UnmarshalMatchedWorkloadV2 decodes a version 2 matched-workload extension
// value. It refuses every other version and any encoding other than the one
// canonical DER form.
func UnmarshalMatchedWorkloadV2(der []byte) (*MatchedWorkloadV2, error) {
	raw, err := decodeCanonicalMatchedWorkloadV2(der)
	if err != nil {
		return nil, err
	}
	if raw.Version != matchedWorkloadV2Version {
		return nil, fmt.Errorf("armtls: matched-workload version %d is not %d", raw.Version, matchedWorkloadV2Version)
	}
	if len(raw.AllowlistDigest) != allowlistDigestSize {
		return nil, fmt.Errorf("armtls: matched-workload v2 allowlist digest must be %d bytes, got %d", allowlistDigestSize, len(raw.AllowlistDigest))
	}
	m := &MatchedWorkloadV2{
		Name: raw.Name,
		Role: raw.Role,
	}
	copy(m.AllowlistDigest[:], raw.AllowlistDigest)
	if err := m.validate(); err != nil {
		return nil, err
	}
	return m, nil
}

// decodeCanonicalMatchedWorkloadV2 refuses der unless re-encoding the decoded
// value gives the same bytes, so trailing data and non-DER forms fail.
func decodeCanonicalMatchedWorkloadV2(der []byte) (matchedWorkloadV2ASN1, error) {
	var raw matchedWorkloadV2ASN1
	if _, err := asn1.Unmarshal(der, &raw); err != nil {
		return raw, fmt.Errorf("armtls: unmarshal matched workload v2: %w", err)
	}
	reencoded, err := asn1.Marshal(raw)
	if err != nil {
		return raw, fmt.Errorf("armtls: re-encode matched workload v2: %w", err)
	}
	if !bytes.Equal(reencoded, der) {
		return raw, fmt.Errorf("armtls: matched-workload extension is not in canonical DER (%d bytes, canonical is %d)", len(der), len(reencoded))
	}
	return raw, nil
}

// MatchedWorkloadV2FromCert returns the certificate's version 2 matched-workload
// stamp, or nil when it carries none. A malformed, duplicated or version 1
// stamp is an error. Trust the result only for a cert already verified against
// the mesh CA; this function does not check a signature.
func MatchedWorkloadV2FromCert(cert *x509.Certificate) (*MatchedWorkloadV2, error) {
	var found *MatchedWorkloadV2
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(OIDMatchedWorkload) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("armtls: certificate carries more than one matched-workload extension")
		}
		m, err := UnmarshalMatchedWorkloadV2(ext.Value)
		if err != nil {
			return nil, err
		}
		found = m
	}
	return found, nil
}
