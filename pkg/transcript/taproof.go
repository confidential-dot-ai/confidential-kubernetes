package transcript

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

const (
	taFoundingLabel = "EXPORTER-c8s-ta-founding-v2"
	taHandoffLabel  = "EXPORTER-c8s-ta-handoff-v2"

	taHandoffChallengePrefix = "c8s-ta-handoff-challenge/v2\x00"
	taMemberProofPrefix      = "c8s-ta-member-proof/v2\x00"

	taExporterBytes = 32
)

var (
	errSlotOutOfRange   = errors.New("transcript: slot is not below the replica slot count")
	errMissingMeshCA    = errors.New("transcript: slot 0 founding requires the mesh CA SPKI hash")
	errUnexpectedMeshCA = errors.New("transcript: only slot 0 founding binds a mesh CA SPKI hash")
)

// TAProof is what a founding or handoff proof binds on one TLS connection, plus
// the cluster's ReplicaSlots, which Slot must be below. Exporter is that
// connection's exporter for the operation's label. Challenge is the verifier's
// nonce for founding and TAHandoffChallenge for handoff.
type TAProof struct {
	Exporter         [taExporterBytes]byte
	Challenge        [sha256.Size]byte
	ClusterID        string
	Slot             uint32
	ReplicaSlots     uint32
	MemberSPKISHA256 [sha256.Size]byte
}

// TAHandoffSnapshot is the genesis and the verified pair of committed heads a
// handoff challenge binds.
type TAHandoffSnapshot struct {
	Genesis [sha256.Size]byte
	Public  Head
	Private Head
}

// TAHandoffChallenge is the handoff challenge for the sending TA's nonce and
// the snapshot it retains.
func TAHandoffChallenge(nonce [nonceBytes]byte, s TAHandoffSnapshot) [sha256.Size]byte {
	return sha256.Sum256(taHandoffChallengePreimage(nonce, s))
}

// TAFounding is the founding proof transcript. meshCASPKISHA256 is set for
// slot 0 and nil for every other slot.
func TAFounding(p TAProof, meshCASPKISHA256 *[sha256.Size]byte) ([sha512.Size384]byte, error) {
	if err := checkFounding(p, meshCASPKISHA256); err != nil {
		return [sha512.Size384]byte{}, err
	}
	return sha512.Sum384(taProofPreimage(taFoundingLabel, p, meshCASPKISHA256)), nil
}

// TAHandoff is the handoff proof transcript, with an empty mesh CA binding.
func TAHandoff(p TAProof) ([sha512.Size384]byte, error) {
	if err := checkSlotInRange(p); err != nil {
		return [sha512.Size384]byte{}, err
	}
	return sha512.Sum384(taProofPreimage(taHandoffLabel, p, nil)), nil
}

// TAMemberMessage is the message the member key signs with ES256 to prove
// possession for transcript t.
func TAMemberMessage(t [sha512.Size384]byte) []byte {
	return append([]byte(taMemberProofPrefix), t[:]...)
}

func taHandoffChallengePreimage(nonce [nonceBytes]byte, s TAHandoffSnapshot) []byte {
	p := []byte(taHandoffChallengePrefix)
	p = appendLengthPrefixed(p, nonce[:])
	p = appendLengthPrefixed(p, s.Genesis[:])
	p = appendHead(p, s.Public)
	return appendHead(p, s.Private)
}

func appendHead(p []byte, h Head) []byte {
	p = binary.BigEndian.AppendUint64(p, h.Seq)
	return appendLengthPrefixed(p, h.Hash[:])
}

func checkFounding(p TAProof, meshCASPKISHA256 *[sha256.Size]byte) error {
	if err := checkSlotInRange(p); err != nil {
		return err
	}
	return checkFoundingMeshCA(p.Slot, meshCASPKISHA256)
}

func checkSlotInRange(p TAProof) error {
	if p.Slot >= p.ReplicaSlots {
		return errSlotOutOfRange
	}
	return nil
}

func checkFoundingMeshCA(slot uint32, meshCASPKISHA256 *[sha256.Size]byte) error {
	if slot == 0 && meshCASPKISHA256 == nil {
		return errMissingMeshCA
	}
	if slot != 0 && meshCASPKISHA256 != nil {
		return errUnexpectedMeshCA
	}
	return nil
}

func taProofPreimage(label string, p TAProof, meshCASPKISHA256 *[sha256.Size]byte) []byte {
	b := appendLengthPrefixed(nil, []byte(label))
	b = appendLengthPrefixed(b, p.Exporter[:])
	b = appendLengthPrefixed(b, p.Challenge[:])
	b = appendLengthPrefixed(b, []byte(p.ClusterID))
	b = binary.BigEndian.AppendUint32(b, p.Slot)
	b = appendLengthPrefixed(b, p.MemberSPKISHA256[:])
	return appendLengthPrefixed(b, meshCABinding(meshCASPKISHA256))
}

// meshCABinding is the bound mesh CA SPKI hash, or empty bytes for a nil hash.
func meshCABinding(meshCASPKISHA256 *[sha256.Size]byte) []byte {
	if meshCASPKISHA256 == nil {
		return nil
	}
	return meshCASPKISHA256[:]
}
