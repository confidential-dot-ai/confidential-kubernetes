package taha

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log/slog"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// Anchor is the measured Trust Authority anchor: its initial operator keys and replica slots.
type Anchor struct {
	OperatorKeys []*ecdsa.PublicKey
	ReplicaSlots int
}

// INVARIANT: no version 2 refusal names a private seq, hash, count or roster key.
var (
	errHoldsNoChain   = fmt.Errorf("%w: the replica holds no chain yet", ErrUnavailable)
	errCannotServe    = fmt.Errorf("%w: this replica cannot serve at the public head", ErrUnavailable)
	errStoreUnwritten = fmt.Errorf("%w: the store does not hold the held chains yet", ErrUnavailable)
)

// chainPair is what a version 2 replica holds once founded: both chains with their replays, and why the store does not
// hold the chains, nil once it does.
type chainPair struct {
	public        []cdschain.Envelope
	publicState   cdschain.PublicState
	private       []cdschain.Envelope
	privatePrefix cdschain.PrivatePrefix
	stored        error
}

// foundingRequest founds a version 2 replica: the public genesis entry and the founding roster.
type foundingRequest struct {
	Public  cdschain.Envelope   `json:"public"`
	Private []cdschain.Envelope `json:"private"`
}

// validateAnchor holds a version 2 config to one replica slot, one endpoint and a known slot, and refuses version 1
// inputs.
func validateAnchor(cfg Config) error {
	if cfg.Anchor == nil {
		return nil
	}
	switch {
	case cfg.Anchor.ReplicaSlots != 1:
		return errors.New("a version 2 replica requires an anchor with one replica slot")
	case len(cfg.Endpoints) != cfg.Anchor.ReplicaSlots:
		return errors.New("a version 2 replica requires one endpoint per replica slot")
	case cfg.Self < 0 || cfg.Self >= len(cfg.Endpoints):
		return errors.New("a version 2 replica requires its slot")
	case cfg.InputConfigMap != "" || cfg.OperatorKeys != nil:
		return errors.New("a version 2 replica does not take policy input or launch operator keys")
	}
	return nil
}

func (p *chainPair) founded() bool {
	return p != nil && len(p.public) > 0
}

func holdsSlot(members cdschain.MemberSlots, slot int, key *ecdsa.PublicKey) bool {
	keys := members.Keys()
	return slot < len(keys) && keys[slot] != nil && keys[slot].Equal(key)
}

// storeHead is the head record a version 2 replica writes to the store for either chain.
func storeHead(cluster string, seq uint64, hash cdschain.Hash) cdschain.Head {
	return cdschain.Head{
		V:       2,
		Cluster: cluster,
		Seq:     seq,
		Hash:    hash,
	}
}

func (r *Replica) publicHeadLocked() cdschain.Head {
	return storeHead(r.cfg.Cluster, r.v2.publicState.Head.Seq, r.v2.publicState.Head.Hash)
}

// pendingV2Locked reports whether the replica takes a genesis: it holds no pair, and its store holds no chain.
func (r *Replica) pendingV2Locked() bool {
	return !r.v2.founded() && !r.joining
}

func (r *Replica) v2RefusalLocked() error {
	switch {
	case !r.v2.founded():
		return errHoldsNoChain
	case !holdsSlot(r.v2.privatePrefix.Members, r.slot(), &r.member.PublicKey):
		return errCannotServe
	}
	return r.v2.stored
}

// v2StatusLocked reports the public chain alone.
func (r *Replica) v2StatusLocked() Status {
	s := Status{
		Slot:       r.slot(),
		Pending:    r.pendingV2Locked(),
		StoreError: errorText(r.v2.stored),
		Serving:    errorText(r.v2RefusalLocked()),
	}
	if r.v2.founded() {
		held := r.publicHeadLocked()
		s.Held = &held
		s.ChainEntries = len(r.v2.public)
	}
	return s
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// found makes a pending version 2 replica hold a genesis and its founding roster.
func (r *Replica) found(req foundingRequest) error {
	pair, err := r.foundedPair(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.pendingV2Locked() {
		return ErrNotPending
	}
	*r.v2 = pair
	slog.Info("Trust Authority replica holds the version 2 chains", "audit", true, "genesis", pair.publicState.Genesis)
	return nil
}

// foundedPair verifies req as this replica's genesis and a roster that gives its member key its slot.
func (r *Replica) foundedPair(req foundingRequest) (chainPair, error) {
	anchors := cdschain.AnchorKeys{TA: r.cfg.Anchor.OperatorKeys}
	genesisHead := cdschain.PublicHead{Hash: req.Public.Hash(cdschain.Public)}
	genesis, err := cdschain.ReplayPublic([]cdschain.Envelope{req.Public}, anchors, genesisHead)
	if err != nil {
		return chainPair{}, err
	}
	if err := r.bindsGenesis(genesis); err != nil {
		return chainPair{}, err
	}
	prefix, err := cdschain.ReplayFoundingRoster(req.Private, genesis)
	if err != nil {
		return chainPair{}, err
	}
	if !holdsSlot(prefix.Members, r.slot(), &r.member.PublicKey) {
		return chainPair{}, errors.New("the founding roster does not give this replica's member key its slot")
	}
	return chainPair{
		public:        []cdschain.Envelope{req.Public},
		publicState:   genesis,
		private:       req.Private,
		privatePrefix: prefix,
		stored:        errStoreUnwritten,
	}, nil
}

func (r *Replica) bindsGenesis(genesis cdschain.PublicState) error {
	switch {
	case genesis.Cluster != r.cfg.Cluster:
		return errors.New("the genesis is of another cluster")
	case !genesis.CAPublicKey.Equal(r.cfg.Mesh.Current().CA.Key.Public()):
		return errors.New("the genesis names another CA key")
	case genesis.ReplicaSlots != r.cfg.Anchor.ReplicaSlots:
		return errors.New("the genesis replica slots are not the anchor's")
	case !r.writersAllowGenesisKeys():
		return errors.New("the genesis operator keys are refused")
	}
	return nil
}

// writersAllowGenesisKeys holds the genesis operator keys, which ReplayPublic requires to be the anchor's, to
// cfg.Writers.
func (r *Replica) writersAllowGenesisKeys() bool {
	return r.cfg.Writers == nil || r.cfg.Writers(r.cfg.Anchor.OperatorKeys) == nil
}
