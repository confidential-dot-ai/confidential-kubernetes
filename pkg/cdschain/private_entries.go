package cdschain

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// PublicHead is the public chain tip a private entry was committed against.
type PublicHead struct {
	Seq  uint64 `json:"seq"`
	Hash Hash   `json:"hash"`
}

// PrivateEntry is the body of a verified private chain entry.
type PrivateEntry struct {
	Cluster    string
	Genesis    Hash
	PublicHead PublicHead
	Seq        uint64
	Prev       Hash
	Payload    PrivatePayload
}

// PrivatePayload is a MemberAssignment, SecretRecord or InfraDocument.
type PrivatePayload interface {
	validate() error
}

// MemberAssignment makes the key in PubkeyPEM the one active key of replica slot Slot.
type MemberAssignment struct {
	Slot      uint32 `json:"slot"`
	PubkeyPEM string `json:"pubkey_pem"`
}

// SecretRecord binds the secret at Path to the digest of its sealed value; a nil Sealed records its deletion.
type SecretRecord struct {
	Path   string `json:"path"`
	Sealed *Hash  `json:"sealed_sha256"`
}

// InfraDocument is a canonical JSON object for the caller to check as a c8s.infra/v1 document.
type InfraDocument []byte

// INVARIANT: a SignedBody has v 2, and a zero prev at seq 0 (checkBodyFormat).
type privateBody struct {
	V          int             `json:"v"`
	Cluster    string          `json:"cluster"`
	Genesis    Hash            `json:"genesis"`
	PublicHead PublicHead      `json:"public_head"`
	Seq        uint64          `json:"seq"`
	Prev       Hash            `json:"prev"`
	Type       string          `json:"type"`
	Payload    json.RawMessage `json:"payload"`
}

// ParsePrivateEntry reads a private chain entry from body. Its errors quote no input.
func ParsePrivateEntry(body SignedBody) (PrivateEntry, error) {
	if body.Side() != Private {
		return PrivateEntry{}, errors.New("entry did not verify as a private chain entry")
	}
	var wire privateBody
	if err := jcs.UnmarshalExact(body.raw, MaxEntryBytes, &wire); err != nil {
		return PrivateEntry{}, errors.New("private entry body is not exactly the private entry format")
	}
	if wire.Cluster == "" {
		return PrivateEntry{}, errors.New("private entry names no cluster")
	}
	payload, err := decodePrivatePayload(wire.Type, wire.Payload)
	if err != nil {
		return PrivateEntry{}, err
	}
	return PrivateEntry{
		Cluster:    wire.Cluster,
		Genesis:    wire.Genesis,
		PublicHead: wire.PublicHead,
		Seq:        wire.Seq,
		Prev:       wire.Prev,
		Payload:    payload,
	}, nil
}

func decodePrivatePayload(entryType string, raw json.RawMessage) (PrivatePayload, error) {
	switch entryType {
	case "member":
		return decodeExactPayload[MemberAssignment](raw)
	case "secret":
		return decodeExactPayload[SecretRecord](raw)
	case "infra":
		return InfraDocument(raw), InfraDocument(raw).validate()
	}
	return nil, errors.New("entry type is not a private chain type")
}

// decodeExactPayload decodes raw, a canonical JSON value, exactly into P and validates it.
func decodeExactPayload[P PrivatePayload](raw json.RawMessage) (PrivatePayload, error) {
	var payload P
	if err := jcs.UnmarshalExact(raw, MaxEntryBytes, &payload); err != nil {
		return nil, errors.New("private entry payload does not have exactly the fields of its type")
	}
	return payload, payload.validate()
}

func (m MemberAssignment) validate() error {
	return checkPublicKeyPEM("member pubkey_pem", m.PubkeyPEM)
}

func (r SecretRecord) validate() error {
	if r.Path == "" {
		return errors.New("secret payload names no path")
	}
	return nil
}

func (d InfraDocument) validate() error {
	if jsontext.Value(d).Kind() != '{' {
		return errors.New("infra payload is not a JSON object")
	}
	return nil
}
