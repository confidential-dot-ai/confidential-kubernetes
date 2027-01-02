package cdschain

import (
	"crypto/ecdsa"
	"errors"
	"slices"

	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
)

// MemberSlots holds the active member key of each replica slot; a nil key is an empty slot.
type MemberSlots struct {
	keys []*ecdsa.PublicKey
}

// NewMemberSlots returns replicaSlots empty slots.
func NewMemberSlots(replicaSlots int) MemberSlots {
	return MemberSlots{
		keys: make([]*ecdsa.PublicKey, replicaSlots),
	}
}

// Keys returns the key of each slot in slot order, nil for an empty slot. Callers must not modify the keys.
func (s MemberSlots) Keys() []*ecdsa.PublicKey {
	return slices.Clone(s.keys)
}

// Assign returns the slots after a member entry past the founding prefix; s does not change. assignment is
// from ParsePrivateEntry, signer is the one key the entry verified under, and operators are those active
// after the public entry it cites.
func (s MemberSlots) Assign(assignment MemberAssignment, signer *ecdsa.PublicKey, operators []*ecdsa.PublicKey) (MemberSlots, error) {
	if !s.mayAssign(signer, operators) {
		return MemberSlots{}, errors.New("member entry signer is neither an operator nor an active member")
	}
	if !s.hasSlot(assignment.Slot) {
		return MemberSlots{}, errors.New("member slot is outside the replica slots")
	}
	key, err := runtimemeasure.ParsePublicKeyPEM([]byte(assignment.PubkeyPEM))
	if err != nil {
		return MemberSlots{}, errors.New("member pubkey_pem is not a P-256 public key")
	}
	slot := int(assignment.Slot)
	if s.heldByOtherSlot(slot, key) {
		return MemberSlots{}, errors.New("member key already holds another slot")
	}
	keys := slices.Clone(s.keys)
	keys[slot] = key
	return MemberSlots{
		keys: keys,
	}, nil
}

func (s MemberSlots) mayAssign(signer *ecdsa.PublicKey, operators []*ecdsa.PublicKey) bool {
	if signer == nil {
		return false
	}
	return slices.ContainsFunc(operators, sameKeyAs(signer)) || slices.ContainsFunc(s.keys, sameKeyAs(signer))
}

func (s MemberSlots) hasSlot(slot uint32) bool {
	return uint64(slot) < uint64(len(s.keys))
}

func (s MemberSlots) heldByOtherSlot(slot int, key *ecdsa.PublicKey) bool {
	for other, held := range s.keys {
		if other != slot && sameKeyAs(key)(held) {
			return true
		}
	}
	return false
}

// sameKeyAs compares public keys by curve point, so two PEM encodings of one key match; an empty slot matches none.
func sameKeyAs(want *ecdsa.PublicKey) func(*ecdsa.PublicKey) bool {
	return func(key *ecdsa.PublicKey) bool {
		return key != nil && want != nil && key.Equal(want)
	}
}
