package cdschain

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
)

// rosterSteps are what roster replay does to each founding entry: verify its signature, then parse its body. Tests
// trace them.
type rosterSteps struct {
	verify func(entry Envelope, side Side, keys []*ecdsa.PublicKey) (SignedBody, error)
	parse  func(SignedBody) (PrivateEntry, error)
}

// foundingRoster checks founding entries against genesis, the public state after the genesis entry alone.
type foundingRoster struct {
	genesis PublicState
	steps   rosterSteps
}

// ReplayFoundingRoster replays the founding member entries after genesis, a ReplayPublic state of the genesis entry
// alone, and returns the private prefix they found. Its errors quote no input.
func ReplayFoundingRoster(entries []Envelope, genesis PublicState) (PrivatePrefix, error) {
	return replayFoundingRoster(entries, genesis, rosterSteps{verify: Envelope.VerifySignature, parse: ParsePrivateEntry})
}

func replayFoundingRoster(entries []Envelope, genesis PublicState, steps rosterSteps) (PrivatePrefix, error) {
	if !isReplayedGenesis(genesis) {
		return PrivatePrefix{}, errors.New("founding roster does not follow a replayed public genesis")
	}
	roster := foundingRoster{
		genesis: genesis,
		steps:   steps,
	}
	// The empty prefix's zero head hash is the first founding entry's prev.
	prefix := PrivatePrefix{Members: NewMemberSlots(genesis.ReplicaSlots)}
	for seq, entry := range entries {
		var err error
		if prefix, err = roster.after(prefix, uint64(seq), entry); err != nil {
			return PrivatePrefix{}, fmt.Errorf("founding entry: %w", err)
		}
	}
	if len(entries) != genesis.ReplicaSlots {
		return PrivatePrefix{}, errors.New("founding roster does not assign every replica slot")
	}
	return prefix, nil
}

// isReplayedGenesis reports whether genesis has the signer, replica slots and head of a replayed genesis entry.
func isReplayedGenesis(genesis PublicState) bool {
	return genesis.HeadSigner.Key != nil && checkReplicaSlots(genesis.ReplicaSlots) == nil && isGenesisState(genesis)
}

// after returns prefix after entry, founding entry seq. The genesis signer is the only key it may verify under and
// the only operator Assign accepts.
func (r foundingRoster) after(prefix PrivatePrefix, seq uint64, entry Envelope) (PrivatePrefix, error) {
	founder := []*ecdsa.PublicKey{r.genesis.HeadSigner.Key}
	parsed, err := r.steps.verifyThenParse(entry, founder)
	if err != nil {
		return PrivatePrefix{}, err
	}
	assignment, ok := parsed.Payload.(MemberAssignment)
	if !ok {
		return PrivatePrefix{}, errors.New("not a member entry")
	}
	if !r.assignsSlot(parsed, assignment, prefix, seq) {
		return PrivatePrefix{}, errors.New("does not assign the next slot at genesis")
	}
	members, err := prefix.Members.Assign(assignment, founder[0], founder)
	if err != nil {
		return PrivatePrefix{}, err
	}
	return nextPrefix(parsed, entry.Hash(Private), members), nil
}

// assignsSlot reports whether entry is founding entry seq of genesis's chain, citing genesis, linked to prefix's head
// and assigning slot seq.
func (r foundingRoster) assignsSlot(entry PrivateEntry, assignment MemberAssignment, prefix PrivatePrefix, seq uint64) bool {
	return entry.Cluster == r.genesis.Cluster &&
		entry.Genesis == r.genesis.Genesis &&
		entry.PublicHead == r.genesis.Head &&
		entry.Seq == seq &&
		uint64(assignment.Slot) == seq &&
		entry.Prev == prefix.Head.Hash
}

// INVARIANT: verifyThenParse parses an entry only after it verifies under keys.
func (s rosterSteps) verifyThenParse(entry Envelope, keys []*ecdsa.PublicKey) (PrivateEntry, error) {
	signed, err := s.verify(entry, Private, keys)
	if err != nil {
		return PrivateEntry{}, err
	}
	return s.parse(signed)
}
