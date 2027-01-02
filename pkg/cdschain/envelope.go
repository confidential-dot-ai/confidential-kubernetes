package cdschain

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

const entryFormatVersion = 2

var entryZeroPrev = strings.Repeat("0", 64)

var errEnvelopeSignature = errors.New("entry signature does not verify under any signer key")

// Side names one of a cluster's two chains; each hashes and signs its entries under its own domains.
type Side bool

const (
	Public  Side = false
	Private Side = true
)

// Envelope is a stored chain entry: the exact signed body bytes and the
// base64 signature over them. Its body reaches a parser only through VerifySignature.
type Envelope struct {
	body   []byte
	sigB64 string
}

// SignedBody is an entry body whose signature verified, in the format checkBodyFormat accepts.
type SignedBody struct {
	raw  []byte
	side Side
}

// Side is the chain whose signature domain the body verified under.
func (b SignedBody) Side() Side {
	return b.side
}

type envelopeJSON struct {
	BodyB64 string `json:"body_b64"`
	SigB64  string `json:"sig_b64"`
}

// bodyHeader is decoded with encoding/json/v2, which matches member names exactly.
type bodyHeader struct {
	V    int    `json:"v"`
	Seq  uint64 `json:"seq"`
	Prev string `json:"prev"`
}

// ParseEnvelope reads the stored form of an entry without parsing its body.
func ParseEnvelope(data []byte) (Envelope, error) {
	var wire envelopeJSON
	if err := jcs.UnmarshalExact(data, MaxEntryBytes, &wire); err != nil {
		return Envelope{}, fmt.Errorf("entry envelope: %w", err)
	}
	body, err := decodeCanonicalBase64(wire.BodyB64)
	if err != nil {
		return Envelope{}, fmt.Errorf("entry body_b64: %w", err)
	}
	if _, err := decodeCanonicalBase64(wire.SigB64); err != nil {
		return Envelope{}, fmt.Errorf("entry sig_b64: %w", err)
	}
	return Envelope{
		body:   body,
		sigB64: wire.SigB64,
	}, nil
}

// SignEnvelope signs body, a canonical version 2 entry body, as an entry of side.
func SignEnvelope(side Side, key *ecdsa.PrivateKey, body []byte) (Envelope, error) {
	if key == nil || !isP256(&key.PublicKey) {
		return Envelope{}, errors.New("entry signer key must be P-256")
	}
	if err := checkBodyFormat(body); err != nil {
		return Envelope{}, err
	}
	sigB64, err := operatorauth.SignDetached(key, signedMessage(side, body))
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		body:   bytes.Clone(body),
		sigB64: sigB64,
	}, nil
}

// Encode is the stored form of the entry, and refuses what ParseEnvelope refuses.
func (e Envelope) Encode() ([]byte, error) {
	data, err := jcs.Marshal(envelopeJSON{
		BodyB64: base64.StdEncoding.EncodeToString(e.body),
		SigB64:  e.sigB64,
	})
	if err != nil {
		return nil, err
	}
	if _, err := ParseEnvelope(data); err != nil {
		return nil, err
	}
	return data, nil
}

func (e Envelope) MarshalJSON() ([]byte, error) {
	return e.Encode()
}

// UnmarshalJSON is ParseEnvelope, so it refuses null and a stored form that is not canonical.
func (e *Envelope) UnmarshalJSON(data []byte) error {
	parsed, err := ParseEnvelope(data)
	if err != nil {
		return err
	}
	*e = parsed
	return nil
}

// Equal reports whether e and o are the same body under the same signature.
func (e Envelope) Equal(o Envelope) bool {
	return bytes.Equal(e.body, o.body) && e.sigB64 == o.sigB64
}

// Hash is the entry's identity on side.
func (e Envelope) Hash(side Side) Hash {
	return sha256.Sum256(entryPreimage(side, e.body))
}

// VerifySignature checks that one of keys signed the entry as an entry of
// side, then that its body is canonical, version 2, with a zero prev at seq 0.
func (e Envelope) VerifySignature(side Side, keys []*ecdsa.PublicKey) (SignedBody, error) {
	if !allP256(keys) {
		return SignedBody{}, errors.New("every entry signer key must be P-256")
	}
	if operatorauth.VerifyDetached(keys, signedMessage(side, e.body), e.sigB64) != nil {
		return SignedBody{}, errEnvelopeSignature
	}
	// INVARIANT: VerifySignature does not read the body before its signature verifies.
	if err := checkBodyFormat(e.body); err != nil {
		return SignedBody{}, err
	}
	return SignedBody{
		raw:  e.body,
		side: side,
	}, nil
}

func entryPreimage(side Side, body []byte) []byte {
	if side == Private {
		return slices.Concat([]byte("c8s-private-chain-entry/v2\x00"), body)
	}
	return slices.Concat([]byte("c8s-public-chain-entry/v2\x00"), body)
}

func signedMessage(side Side, body []byte) []byte {
	if side == Private {
		return slices.Concat([]byte("c8s-private-chain-sign/v2\x00"), body)
	}
	return slices.Concat([]byte("c8s-public-chain-sign/v2\x00"), body)
}

func decodeCanonicalBase64(text string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(decoded) == 0 || base64.StdEncoding.EncodeToString(decoded) != text {
		return nil, errors.New("not non-empty canonical padded base64")
	}
	return decoded, nil
}

// checkBodyFormat checks what every version 2 body shares; body decoders check the rest.
func checkBodyFormat(body []byte) error {
	if err := jcs.RequireCanonical(body); err != nil {
		return fmt.Errorf("entry body: %w", err)
	}
	var header bodyHeader
	if jsonv2.Unmarshal(body, &header) != nil {
		return errors.New("entry body header does not decode")
	}
	if header.V != entryFormatVersion {
		return fmt.Errorf("entry format version must be %d", entryFormatVersion)
	}
	if header.Seq == 0 && header.Prev != entryZeroPrev {
		return errors.New("entry 0 must have a prev of 64 zeros")
	}
	return nil
}

func allP256(keys []*ecdsa.PublicKey) bool {
	for _, key := range keys {
		if !isP256(key) {
			return false
		}
	}
	return true
}

func isP256(key *ecdsa.PublicKey) bool {
	return key != nil && key.Curve == elliptic.P256()
}
