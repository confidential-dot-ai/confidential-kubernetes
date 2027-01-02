package cdschain

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"slices"

	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

// AnchorKeys are the initial operator keys of the measured trust anchors. A nil Worker skips the worker anchor check.
type AnchorKeys struct {
	TA     []*ecdsa.PublicKey
	Worker []*ecdsa.PublicKey
}

// OperatorKey is an operator key with its exact PEM text in the chain, as a report's head_signer_pubkey_pem names it.
type OperatorKey struct {
	PEM string
	Key *ecdsa.PublicKey
}

// PublicState is a public chain replayed from genesis. The caller matches Cluster, CAPublicKey and ReplicaSlots to the
// TA anchor and mesh CA, and Genesis to a worker anchor's ta_genesis. TAHistory holds every build accepted since
// genesis, in first-accepted order. Prev is the head entry's prev hash. PreHeadKeys were in force before the head entry,
// ActiveKeys after it, and HeadSigner is the first PreHeadKeys key that signed it.
type PublicState struct {
	Cluster      string
	Genesis      Hash
	Head         PublicHead
	Prev         Hash
	CAPublicKey  *ecdsa.PublicKey
	ReplicaSlots int
	AcceptedTA   []TABuild
	TAHistory    []TABuild
	Pools        []WorkerPool
	Allowlist    AllowlistDigest
	Routes       PublicRoutes
	PreHeadKeys  []OperatorKey
	ActiveKeys   []OperatorKey
	HeadSigner   OperatorKey
	// RoutesRevision is the revision of Routes, 0 before the first routes entry.
	RoutesRevision uint64
}

// ErrRoutesRevision is a routes entry whose revision is not above the held routes revision.
var ErrRoutesRevision = errors.New("the routes revision is not above the held routes revision")

// publicSteps are what replay does to each entry: verify its signature, then parse its body. Tests trace them.
type publicSteps struct {
	verify func(entry Envelope, side Side, keys []*ecdsa.PublicKey) (SignedBody, error)
	parse  func(SignedBody) (PublicEntry, error)
}

// ReplayPublic replays entries from genesis under anchors and requires the tip to be head. Its errors quote no input.
func ReplayPublic(entries []Envelope, anchors AnchorKeys, head PublicHead) (PublicState, error) {
	return replayPublic(entries, anchors, head, publicSteps{verify: Envelope.VerifySignature, parse: ParsePublicEntry})
}

func replayPublic(entries []Envelope, anchors AnchorKeys, head PublicHead, steps publicSteps) (PublicState, error) {
	if len(entries) == 0 {
		return PublicState{}, errors.New("public chain has no genesis")
	}
	state, err := replayGenesis(entries[0], anchors, steps)
	if err != nil {
		return PublicState{}, fmt.Errorf("public entry 0: %w", err)
	}
	for i, entry := range entries[1:] {
		if state, err = state.next(entry, steps); err != nil {
			return PublicState{}, fmt.Errorf("public entry %d: %w", i+1, err)
		}
	}
	return state.endingAt(head)
}

// INVARIANT: verifyThenParse parses an entry only after it verifies under keys.
func (s publicSteps) verifyThenParse(entry Envelope, keys []*ecdsa.PublicKey) (PublicEntry, error) {
	signed, err := s.verify(entry, Public, keys)
	if err != nil {
		return PublicEntry{}, err
	}
	return s.parse(signed)
}

func replayGenesis(entry Envelope, anchors AnchorKeys, steps publicSteps) (PublicState, error) {
	parsed, err := steps.verifyThenParse(entry, anchors.TA)
	if err != nil {
		return PublicState{}, err
	}
	genesis, ok := parsed.Payload.(PublicGenesis)
	if !ok {
		return PublicState{}, errors.New("public chain does not start with a genesis")
	}
	keys, err := genesisOperatorKeys(entry, genesis, anchors)
	if err != nil {
		return PublicState{}, err
	}
	caKey, err := ParseKey(genesis.CAPublicKeyPEM)
	if err != nil {
		return PublicState{}, errors.New("genesis ca_pubkey_pem is not an ECDSA public key")
	}
	return newPublicState(parsed.Cluster, PublicHead{Seq: parsed.Seq, Hash: entry.Hash(Public)}, genesis, caKey, keys), nil
}

func newPublicState(cluster string, head PublicHead, genesis PublicGenesis, caKey *ecdsa.PublicKey, keys []OperatorKey) PublicState {
	return PublicState{
		Cluster:      cluster,
		Genesis:      head.Hash,
		Head:         head,
		CAPublicKey:  caKey,
		ReplicaSlots: genesis.ReplicaSlots,
		AcceptedTA:   genesis.AcceptedTA,
		TAHistory:    slices.Clone(genesis.AcceptedTA),
		PreHeadKeys:  keys,
		ActiveKeys:   keys,
		HeadSigner:   keys[0],
	}
}

// genesisOperatorKeys requires the genesis keys to be each anchor's initial set, and genesis to verify under the first alone.
func genesisOperatorKeys(entry Envelope, genesis PublicGenesis, anchors AnchorKeys) ([]OperatorKey, error) {
	keys, err := parseOperatorKeys(genesis.OperatorKeys)
	if err != nil {
		return nil, err
	}
	if !isSameKeySet(keys, anchors.TA) || (anchors.Worker != nil && !isSameKeySet(keys, anchors.Worker)) {
		return nil, errors.New("genesis operator keys are not the measured anchors' initial keys")
	}
	if _, err := entry.VerifySignature(Public, publicKeys(keys[:1])); err != nil {
		return nil, errors.New("genesis is not signed by its first operator key")
	}
	return keys, nil
}

// Next returns the state after entry, which must verify under the active keys, then follow the head or fail with
// ErrNotNext; s does not change.
func (s PublicState) Next(entry Envelope) (PublicState, error) {
	return s.next(entry, publicSteps{verify: Envelope.VerifySignature, parse: ParsePublicEntry})
}

func (s PublicState) next(entry Envelope, steps publicSteps) (PublicState, error) {
	parsed, err := steps.verifyThenParse(entry, publicKeys(s.ActiveKeys))
	if err != nil {
		return PublicState{}, err
	}
	if !s.isFollowedBy(parsed) {
		return PublicState{}, ErrNotNext
	}
	signer, err := firstSigner(entry, s.ActiveKeys)
	if err != nil {
		return PublicState{}, err
	}
	s.PreHeadKeys = s.ActiveKeys
	s.HeadSigner = signer
	s.Prev = parsed.Prev
	s.Head = PublicHead{Seq: parsed.Seq, Hash: entry.Hash(Public)}
	return s.applied(parsed.Payload)
}

func firstSigner(entry Envelope, keys []OperatorKey) (OperatorKey, error) {
	for _, key := range keys {
		if _, err := entry.VerifySignature(Public, []*ecdsa.PublicKey{key.Key}); err == nil {
			return key, nil
		}
	}
	return OperatorKey{}, errors.New("no active key signed the public entry")
}

func (s PublicState) isFollowedBy(entry PublicEntry) bool {
	return entry.Cluster == s.Cluster && entry.Seq == s.Head.Seq+1 && entry.Prev == s.Head.Hash
}

func (s PublicState) applied(payload PublicPayload) (PublicState, error) {
	switch p := payload.(type) {
	case OperatorKeyRotation:
		keys, err := parseOperatorKeys(p.Keys)
		if err != nil {
			return PublicState{}, err
		}
		s.ActiveKeys = keys
	case AcceptedTA:
		s.AcceptedTA = p.Builds
		s.TAHistory = withNewBuilds(s.TAHistory, p.Builds)
	case WorkerPools:
		s.Pools = p.Pools
	case AllowlistDigest:
		s.Allowlist = p
	case PublicRoutes:
		document, err := routes.ParseV2(p)
		if err != nil {
			return PublicState{}, errors.New("routes payload is not a c8s.routes/v2 document")
		}
		if document.Revision <= s.RoutesRevision {
			return PublicState{}, ErrRoutesRevision
		}
		s.Routes, s.RoutesRevision = p, document.Revision
	default:
		return PublicState{}, errors.New("public chain has a second genesis")
	}
	return s, nil
}

func withNewBuilds(history, builds []TABuild) []TABuild {
	history = slices.Clone(history)
	for _, build := range builds {
		if !slices.Contains(history, build) {
			history = append(history, build)
		}
	}
	return history
}

// endingAt requires the replayed tip to be head.
func (s PublicState) endingAt(head PublicHead) (PublicState, error) {
	if s.Head != head {
		return PublicState{}, errors.New("replayed public chain does not end at the attested head")
	}
	return s, nil
}

// parseOperatorKeys refuses a key that is not P-256 and two texts that decode to one public key.
func parseOperatorKeys(texts []string) ([]OperatorKey, error) {
	keys := make([]OperatorKey, 0, len(texts))
	for i, text := range texts {
		key, err := runtimemeasure.ParsePublicKeyPEM([]byte(text))
		if err != nil {
			return nil, fmt.Errorf("operator key %d is not a P-256 public key", i)
		}
		if slices.ContainsFunc(publicKeys(keys), sameKeyAs(key)) {
			return nil, fmt.Errorf("operator key %d repeats an earlier key", i)
		}
		keys = append(keys, OperatorKey{PEM: text, Key: key})
	}
	return keys, nil
}

func isSameKeySet(keys []OperatorKey, anchor []*ecdsa.PublicKey) bool {
	chain := publicKeys(keys)
	return containsEvery(chain, anchor) && containsEvery(anchor, chain)
}

func containsEvery(set, keys []*ecdsa.PublicKey) bool {
	for _, key := range keys {
		if !slices.ContainsFunc(set, sameKeyAs(key)) {
			return false
		}
	}
	return true
}

func publicKeys(keys []OperatorKey) []*ecdsa.PublicKey {
	out := make([]*ecdsa.PublicKey, len(keys))
	for i, key := range keys {
		out[i] = key.Key
	}
	return out
}
