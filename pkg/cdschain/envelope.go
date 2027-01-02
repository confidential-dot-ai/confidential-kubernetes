package cdschain

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// Side names one of a cluster's two chains; each hashes its entries under its own domain.
type Side bool

const (
	Public  Side = false
	Private Side = true
)

// Envelope is a stored chain entry: the exact signed body bytes and the
// base64 signature over them.
type Envelope struct {
	body   []byte
	sigB64 string
}

type envelopeJSON struct {
	BodyB64 string `json:"body_b64"`
	SigB64  string `json:"sig_b64"`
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

// Hash is the entry's identity on side.
func (e Envelope) Hash(side Side) Hash {
	return sha256.Sum256(entryPreimage(side, e.body))
}

func entryPreimage(side Side, body []byte) []byte {
	if side == Private {
		return slices.Concat([]byte("c8s-private-chain-entry/v2\x00"), body)
	}
	return slices.Concat([]byte("c8s-public-chain-entry/v2\x00"), body)
}

func decodeCanonicalBase64(text string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(decoded) == 0 || base64.StdEncoding.EncodeToString(decoded) != text {
		return nil, errors.New("not non-empty canonical padded base64")
	}
	return decoded, nil
}
