package cdschain

import (
	"crypto/ecdsa"
	"strings"
	"testing"
)

// Bump with specCommit: re-copy member-slots.json from test-vectors/, then update these constants.
const (
	memberSlotsVectorsSHA256 = "a38c28f9818f90b298dc4e38230728ef7571bd0a05ee1be3f13bc542fd479e88"
	memberSlotsVectorCount   = 7
)

type memberSlotsVector struct {
	Name  string `json:"name"`
	Input struct {
		OperatorKeys []string `json:"operator_keys"`
		ReplicaSlots int      `json:"replica_slots"`
		Assignments  []struct {
			Slot       uint32 `json:"slot"`
			Key        string `json:"key"`
			VerifiedBy string `json:"verified_by"`
		} `json:"assignments"`
	} `json:"input"`
	Expected struct {
		Accepted bool      `json:"accepted"`
		Slots    []*string `json:"slots"`
	} `json:"expected"`
}

// labelledKeys gives each vector key label its own P-256 key.
type labelledKeys map[string]*ecdsa.PublicKey

func (k labelledKeys) key(t *testing.T, label string) *ecdsa.PublicKey {
	t.Helper()
	if k[label] == nil {
		k[label] = &p256Key(t).PublicKey
	}
	return k[label]
}

func TestMemberSlotsVectors(t *testing.T) {
	cases := readSpecVectors[memberSlotsVector](t, "member-slots.json", memberSlotsVectorsSHA256)
	if len(cases) != memberSlotsVectorCount {
		t.Fatalf("got %d member slot vectors, want %d", len(cases), memberSlotsVectorCount)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			keys := labelledKeys{}
			slots, accepted := applyVectorAssignments(t, tc, keys)
			if accepted != tc.Expected.Accepted {
				t.Fatalf("assignments accepted = %t, want %t", accepted, tc.Expected.Accepted)
			}
			got := slots.Keys()
			if len(got) != len(tc.Expected.Slots) {
				t.Fatalf("got %d slots, want %d", len(got), len(tc.Expected.Slots))
			}
			for slot, label := range tc.Expected.Slots {
				if (label == nil) != (got[slot] == nil) || (label != nil && !got[slot].Equal(keys.key(t, *label))) {
					t.Fatalf("slot %d holds a different key than the vector", slot)
				}
			}
		})
	}
}

// applyVectorAssignments applies the case's assignments in order and returns the slots before the first refused one.
func applyVectorAssignments(t *testing.T, tc memberSlotsVector, keys labelledKeys) (MemberSlots, bool) {
	t.Helper()
	operators := make([]*ecdsa.PublicKey, len(tc.Input.OperatorKeys))
	for i, label := range tc.Input.OperatorKeys {
		operators[i] = keys.key(t, label)
	}
	slots := NewMemberSlots(tc.Input.ReplicaSlots)
	for _, a := range tc.Input.Assignments {
		assignment := MemberAssignment{
			Slot:      a.Slot,
			PubkeyPEM: publicKeyPEM(t, keys.key(t, a.Key)),
		}
		next, err := slots.Assign(assignment, keys.key(t, a.VerifiedBy), operators)
		if err != nil {
			return slots, false
		}
		slots = next
	}
	return slots, true
}

func TestMemberKeyIdentityIgnoresPEMText(t *testing.T) {
	operator := &p256Key(t).PublicKey
	lfPEM := publicKeyPEM(t, &p256Key(t).PublicKey)
	empty := NewMemberSlots(2)
	slots, err := empty.Assign(MemberAssignment{Slot: 0, PubkeyPEM: lfPEM}, operator, []*ecdsa.PublicKey{operator})
	if err != nil {
		t.Fatal(err)
	}
	if empty.Keys()[0] != nil {
		t.Fatal("Assign changed its receiver")
	}
	crlfEntry, err := ParsePrivateEntry(verifiedPrivateBody(t, privateBodyFields("member", memberPayload(1, strings.ReplaceAll(lfPEM, "\n", "\r\n")))))
	if err != nil {
		t.Fatal(err)
	}
	crlfToSlot1 := crlfEntry.Payload.(MemberAssignment)
	crlfToSlot0 := MemberAssignment{Slot: 0, PubkeyPEM: crlfToSlot1.PubkeyPEM}
	if _, err := slots.Assign(crlfToSlot0, operator, []*ecdsa.PublicKey{operator}); err != nil {
		t.Fatalf("Assign refused the key's own slot in another PEM encoding: %v", err)
	}
	if _, err := slots.Assign(crlfToSlot1, operator, []*ecdsa.PublicKey{operator}); err == nil {
		t.Fatal("Assign gave one key a second slot through another PEM encoding")
	}
}

func TestMemberSlotsAssignRefuses(t *testing.T) {
	operator := &p256Key(t).PublicKey
	for name, tc := range map[string]struct {
		keyPEM string
		signer *ecdsa.PublicKey
	}{
		"P-384 key":  {p384PEM(t), operator},
		"not PEM":    {plantedInput, operator},
		"nil signer": {publicKeyPEM(t, &p256Key(t).PublicKey), nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewMemberSlots(1).Assign(MemberAssignment{PubkeyPEM: tc.keyPEM}, tc.signer, []*ecdsa.PublicKey{operator})
			if err == nil || strings.Contains(err.Error(), plantedInput) {
				t.Fatalf("Assign = %v, want a refusal that does not quote the input", err)
			}
		})
	}
}

func TestMemberSlotsKeysIsACopy(t *testing.T) {
	slots := NewMemberSlots(1)
	slots.Keys()[0] = &p256Key(t).PublicKey
	if slots.Keys()[0] != nil {
		t.Fatal("writing to the result of Keys changed the slots")
	}
}
