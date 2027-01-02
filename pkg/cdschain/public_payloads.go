package cdschain

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

var publicKeyPEMPattern = regexp.MustCompile(`^-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n-----END PUBLIC KEY-----(?:\r?\n)?$`)

// PublicEntry is the body of a verified public chain entry.
type PublicEntry struct {
	Cluster string
	Seq     uint64
	Prev    Hash
	Payload PublicPayload
}

// PublicPayload is an OperatorKeyRotation.
type PublicPayload interface {
	validatePublic() error
}

// OperatorKeyRotation replaces the operator key set, as PEM text in signed order.
type OperatorKeyRotation struct {
	Keys []string `json:"keys"`
}

// INVARIANT: a SignedBody has v 2, and a zero prev at seq 0 (checkBodyFormat).
type publicBody struct {
	V       int             `json:"v"`
	Cluster string          `json:"cluster"`
	Seq     uint64          `json:"seq"`
	Prev    Hash            `json:"prev"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// ParsePublicEntry reads a public chain entry from body. Its errors quote no input.
func ParsePublicEntry(body SignedBody) (PublicEntry, error) {
	if body.Side() != Public {
		return PublicEntry{}, errors.New("entry did not verify as a public chain entry")
	}
	var wire publicBody
	if err := jcs.UnmarshalExact(body.raw, MaxEntryBytes, &wire); err != nil {
		return PublicEntry{}, fmt.Errorf("public entry body: %w", err)
	}
	if err := checkClusterAndGenesis(wire); err != nil {
		return PublicEntry{}, err
	}
	payload, err := decodePublicPayload(wire.Type, wire.Payload)
	if err != nil {
		return PublicEntry{}, fmt.Errorf("public entry payload: %w", err)
	}
	return PublicEntry{
		Cluster: wire.Cluster,
		Seq:     wire.Seq,
		Prev:    wire.Prev,
		Payload: payload,
	}, nil
}

func checkClusterAndGenesis(wire publicBody) error {
	if wire.Cluster == "" {
		return errors.New("public entry cluster must not be empty")
	}
	if (wire.Seq == 0) != (wire.Type == "genesis") {
		return errors.New("a public entry must be genesis exactly when its seq is 0")
	}
	return nil
}

func decodePublicPayload(entryType string, raw json.RawMessage) (PublicPayload, error) {
	switch entryType {
	case "operator_keys":
		return decodePayload[OperatorKeyRotation](raw)
	}
	return nil, errors.New("entry type is not a public chain type")
}

// decodePayload decodes raw, a canonical JSON value, exactly into P and validates it.
func decodePayload[P PublicPayload](raw []byte) (PublicPayload, error) {
	var payload P
	if err := jcs.UnmarshalExact(raw, MaxEntryBytes, &payload); err != nil {
		return nil, err
	}
	return validated(payload)
}

func validated(payload PublicPayload) (PublicPayload, error) {
	if err := payload.validatePublic(); err != nil {
		return nil, err
	}
	return payload, nil
}

func (r OperatorKeyRotation) validatePublic() error {
	return checkNonEmptySet("keys", r.Keys, checkOperatorKey)
}

func checkNonEmptySet[T any](name string, items []T, check func(T) error) error {
	if err := checkNotEmpty(name, len(items)); err != nil {
		return err
	}
	return checkSet(name, items, check)
}

// checkSet requires items to be a JSON array of distinct values that each pass check.
func checkSet[T any](name string, items []T, check func(T) error) error {
	if items == nil {
		return fmt.Errorf("%s must be an array", name)
	}
	if err := checkDistinct(name, items); err != nil {
		return err
	}
	for i, item := range items {
		if err := check(item); err != nil {
			return fmt.Errorf("%s %d: %w", name, i, err)
		}
	}
	return nil
}

// checkDistinct requires that no two items encode to the same JSON value.
func checkDistinct[T any](name string, items []T) error {
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		key, err := jcs.Marshal(item)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if seen[string(key)] {
			return fmt.Errorf("%s must hold distinct values", name)
		}
		seen[string(key)] = true
	}
	return nil
}

func checkOperatorKey(key string) error { return checkPublicKeyPEM("operator key", key) }

func checkPublicKeyPEM(field, key string) error {
	if !publicKeyPEMPattern.MatchString(key) || !hasBase64PEMBody(key) {
		return fmt.Errorf("%s must be one PEM block labelled PUBLIC KEY", field)
	}
	return nil
}

func hasBase64PEMBody(key string) bool {
	block, _ := pem.Decode([]byte(key))
	return block != nil
}

func checkNotEmpty(field string, length int) error {
	if length == 0 {
		return fmt.Errorf("%s must not be empty", field)
	}
	return nil
}
