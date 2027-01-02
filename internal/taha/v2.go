package taha

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/httputil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// Anchor is the measured Trust Authority anchor: its initial operator keys and replica slots.
type Anchor struct {
	OperatorKeys []*ecdsa.PublicKey
	ReplicaSlots int
}

// maxFoundingBytes holds a genesis and a one-slot roster: two envelopes of at most MaxEntryBytes and the JSON around
// them.
const maxFoundingBytes = 2*cdschain.MaxEntryBytes + 64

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

// publicChain is a page of the held public chain and its head.
type publicChain struct {
	Entries []cdschain.Envelope `json:"entries"`
	Head    cdschain.Head       `json:"head"`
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

// runV2 looks for a chain in the store every Gossip/2 while the replica holds none.
func (r *Replica) runV2(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.Gossip / 2)
	defer ticker.Stop()
	for {
		r.findChain(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *Replica) serveFounding(w http.ResponseWriter, req *http.Request) {
	var f foundingRequest
	if readRequest(w, req, maxFoundingBytes, &f) {
		reply(w, nil, r.found(f))
	}
}

// readRequest decodes a body of at most limit bytes strictly into v; its 400 text does not quote the body.
func readRequest(w http.ResponseWriter, req *http.Request, limit int64, v any) bool {
	body, ok := httputil.ReadCappedBody(w, req, limit)
	if ok && cdschain.DecodeStrict(body, v) != nil {
		http.Error(w, "the request is not a version 2 request", http.StatusBadRequest)
		return false
	}
	return ok
}

// servePublicChain answers while the replica refuses too: the entries verify by signature.
func (r *Replica) servePublicChain(w http.ResponseWriter, req *http.Request) {
	from, err := strconv.ParseUint(req.URL.Query().Get("from"), 10, 64)
	if err != nil {
		http.Error(w, "from must be a seq", http.StatusBadRequest)
		return
	}
	page, ok := r.publicPage(from)
	if !ok {
		reply(w, nil, errHoldsNoChain)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (r *Replica) publicPage(from uint64) (publicChain, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.v2.founded() {
		return publicChain{}, false
	}
	page := publicChain{
		Head: r.publicHeadLocked(),
	}
	if held := uint64(len(r.v2.public)); from < held {
		page.Entries = r.v2.public[from:min(held, from+chainPage)]
	}
	return page, true
}
