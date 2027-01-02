package cdschain

import (
	"crypto/ecdsa"
	"errors"
	"slices"
)

// ErrHeadsChanged reports a chain head read at compare-and-swap that is not the head the entry was checked against.
var ErrHeadsChanged = errors.New("a chain head changed before compare-and-swap")

// PublicHistory holds each replayed public entry's head and the operator keys in force after it. The errors of the
// Authorize functions quote no input.
type PublicHistory struct {
	cluster string
	// INVARIANT: epochs[seq] is the public entry at seq; Extend appends only seq len(epochs).
	epochs []publicEpoch
}

type publicEpoch struct {
	head      PublicHead
	operators []*ecdsa.PublicKey
}

// PrivateHead names a private chain entry by its seq and hash.
type PrivateHead struct {
	Seq  uint64
	Hash Hash
}

// PrivatePrefix is a verified private chain: its head, its member slots and the public entry its head cites.
type PrivatePrefix struct {
	Head       PrivateHead
	Members    MemberSlots
	PublicHead PublicHead
}

// ChainHeads are both chains' heads read at compare-and-swap.
type ChainHeads struct {
	Public  PublicHead
	Private PrivateHead
}

// privateSteps are the spec's traced steps, named as in its vectors. Tests trace them.
type privateSteps struct {
	verify func(entry Envelope, keys []*ecdsa.PublicKey) (SignedBody, *ecdsa.PublicKey, error)
	parse  func(SignedBody) (PrivateEntry, error)
	cas    func(heads ChainHeads, public PublicHead, private PrivateHead) error
}

var privateAuthorization = privateSteps{
	verify: verifiedSigner,
	parse:  ParsePrivateEntry,
	cas:    ChainHeads.requireUnchanged,
}

// Extend returns h after state, the replay state of the entry after h's tip; it checks seq, cluster and genesis.
func (h PublicHistory) Extend(state PublicState) (PublicHistory, error) {
	if !h.isExtendedBy(state) {
		return PublicHistory{}, errors.New("public state is not the next entry of the history")
	}
	epoch := publicEpoch{
		head:      state.Head,
		operators: publicKeys(state.ActiveKeys),
	}
	return PublicHistory{
		cluster: state.Cluster,
		epochs:  slices.Concat(h.epochs, []publicEpoch{epoch}),
	}, nil
}

func (h PublicHistory) isExtendedBy(state PublicState) bool {
	if len(h.epochs) == 0 {
		return isGenesisState(state)
	}
	return state.Cluster == h.cluster && state.Genesis == h.genesis() && state.Head.Seq == h.tip().head.Seq+1
}

// isGenesisState reports whether state is the one after the genesis entry, whose hash is the chain's genesis.
func isGenesisState(state PublicState) bool {
	return state.Head.Seq == 0 && state.Head.Hash == state.Genesis
}

// epochAt returns the entry head names, when h holds it. Callers must not modify its keys.
func (h PublicHistory) epochAt(head PublicHead) (publicEpoch, bool) {
	if head.Seq >= uint64(len(h.epochs)) || h.epochs[head.Seq].head != head {
		return publicEpoch{}, false
	}
	return h.epochs[head.Seq], true
}

func (h PublicHistory) genesis() Hash {
	return h.epochs[0].head.Hash
}

func (h PublicHistory) tip() publicEpoch {
	return h.epochs[len(h.epochs)-1]
}

// AuthorizeAppend checks entry as the next private entry after prefix, citing the tip of history, against heads. It
// returns the entry and the prefix after it.
func AuthorizeAppend(history PublicHistory, prefix PrivatePrefix, heads ChainHeads, entry Envelope) (PrivateEntry, PrivatePrefix, error) {
	return privateAuthorization.authorizeAppend(history, prefix, heads, entry)
}

func (s privateSteps) authorizeAppend(history PublicHistory, prefix PrivatePrefix, heads ChainHeads, entry Envelope) (PrivateEntry, PrivatePrefix, error) {
	if len(history.epochs) == 0 {
		return PrivateEntry{}, PrivatePrefix{}, errors.New("public history has no genesis")
	}
	parsed, next, err := s.followingPrefix(history, prefix, history.tip(), entry)
	if err != nil {
		return PrivateEntry{}, PrivatePrefix{}, err
	}
	if err := s.cas(heads, history.tip().head, prefix.Head); err != nil {
		return PrivateEntry{}, PrivatePrefix{}, err
	}
	return parsed, next, nil
}

// followingPrefix checks entry as the next entry after prefix, citing cited, and returns the prefix after it.
// INVARIANT: followingPrefix parses an entry only after it verifies under a key from authenticated history.
func (s privateSteps) followingPrefix(history PublicHistory, prefix PrivatePrefix, cited publicEpoch, entry Envelope) (PrivateEntry, PrivatePrefix, error) {
	signed, signer, err := s.verify(entry, slices.Concat(cited.operators, prefix.Members.Keys()))
	if err != nil {
		return PrivateEntry{}, PrivatePrefix{}, err
	}
	parsed, err := s.parse(signed)
	if err != nil {
		return PrivateEntry{}, PrivatePrefix{}, err
	}
	if err := prefix.requireFollowedBy(parsed, history, cited); err != nil {
		return PrivateEntry{}, PrivatePrefix{}, err
	}
	members, err := prefix.membersAfter(parsed.Payload, signer, cited.operators)
	if err != nil {
		return PrivateEntry{}, PrivatePrefix{}, err
	}
	return parsed, nextPrefix(parsed, entry.Hash(Private), members), nil
}

func nextPrefix(entry PrivateEntry, entryHash Hash, members MemberSlots) PrivatePrefix {
	return PrivatePrefix{
		Head:       PrivateHead{Seq: entry.Seq, Hash: entryHash},
		Members:    members,
		PublicHead: entry.PublicHead,
	}
}

// verifiedSigner tries keys one at a time and returns the body and the first key entry verifies under.
func verifiedSigner(entry Envelope, keys []*ecdsa.PublicKey) (SignedBody, *ecdsa.PublicKey, error) {
	for _, key := range keys {
		if signed, err := entry.VerifySignature(Private, []*ecdsa.PublicKey{key}); err == nil {
			return signed, key, nil
		}
	}
	return SignedBody{}, nil, errEnvelopeSignature
}

func (h ChainHeads) requireUnchanged(public PublicHead, private PrivateHead) error {
	if h.Public != public || h.Private != private {
		return ErrHeadsChanged
	}
	return nil
}

// requireFollowedBy requires entry to be the next entry of p's chain, rooted at history's genesis, citing cited.
func (p PrivatePrefix) requireFollowedBy(entry PrivateEntry, history PublicHistory, cited publicEpoch) error {
	if entry.Cluster != history.cluster || entry.Genesis != history.genesis() {
		return errors.New("private entry is not of the public chain's cluster and genesis")
	}
	if entry.Seq != p.Head.Seq+1 || entry.Prev != p.Head.Hash {
		return errors.New("private entry does not follow the private head")
	}
	if entry.PublicHead != cited.head {
		return errors.New("private entry public_head is not the expected public entry")
	}
	if !history.holdsAtOrBefore(p.PublicHead, cited) {
		return errors.New("private head cites a public entry outside the history or after the entry's")
	}
	return nil
}

// holdsAtOrBefore reports whether h holds earlier at or before cited, an entry of h.
func (h PublicHistory) holdsAtOrBefore(earlier PublicHead, cited publicEpoch) bool {
	_, held := h.epochAt(earlier)
	return held && earlier.Seq <= cited.head.Seq
}

// membersAfter returns p's member slots after payload, signed by signer: an operator may sign any entry, and
// MemberSlots.Assign decides a member entry.
func (p PrivatePrefix) membersAfter(payload PrivatePayload, signer *ecdsa.PublicKey, operators []*ecdsa.PublicKey) (MemberSlots, error) {
	if assignment, isMember := payload.(MemberAssignment); isMember {
		return p.Members.Assign(assignment, signer, operators)
	}
	if !slices.ContainsFunc(operators, sameKeyAs(signer)) {
		return MemberSlots{}, errors.New("only an operator may sign a secret or infra entry")
	}
	return p.Members, nil
}
