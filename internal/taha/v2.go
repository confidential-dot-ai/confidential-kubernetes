package taha

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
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
	errForeignHead    = fmt.Errorf("%w: the store holds a chain head this replica did not write", ErrUnavailable)
	errStoreDown      = fmt.Errorf("%w: a store call failed", ErrUnavailable)
	errNotNextPublic  = fmt.Errorf("%w: the entry does not follow the public head; re-read it and resubmit", ErrConflict)
	errPrivateRefused = fmt.Errorf("%w: the private entry is refused", ErrInvalid)
	errNotMember      = errors.New("the private chain takes member entries alone")
	errEntryTooLarge  = fmt.Errorf("%w: the entry is larger than the store holds", ErrInvalid)
	errWriteInDoubt   = fmt.Errorf("%w: the replica holds the entry and writes it to the store", ErrMayHaveCommitted)
)

// chainPair is what a version 2 replica holds once founded: both chains with their replays, its own build checks,
// and why the store does not hold the chains, nil once it does.
type chainPair struct {
	public        []cdschain.Envelope
	publicState   cdschain.PublicState
	publicHistory cdschain.PublicHistory
	private       []cdschain.Envelope
	privatePrefix cdschain.PrivatePrefix
	// own holds each judged build: true when this replica's attestation matches it.
	own    map[cdschain.TABuild]bool
	stored error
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

// heldChain is one chain of the held pair with the store calls that write it.
type heldChain struct {
	side    cdschain.Side
	entries []cdschain.Envelope
	head    cdschain.Head
	getHead func(context.Context) ([]byte, error)
	casHead func(ctx context.Context, old, next []byte) error
	put     func(ctx context.Context, hash cdschain.Hash, data []byte) error
}

// validateAnchor holds a version 2 config to one replica slot, one endpoint, a known slot and an own build check, and
// refuses version 1 inputs.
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
	case cfg.SelfCheckBuild == nil:
		return errors.New("a version 2 replica requires an own build check")
	}
	return nil
}

func (p *chainPair) founded() bool {
	return p != nil && len(p.public) > 0
}

func (p *chainPair) acceptsOwnBuild() bool {
	return slices.ContainsFunc(p.publicState.AcceptedTA, func(b cdschain.TABuild) bool { return p.own[b] })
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

// encodeHead is the stored form of h; marshaling a Head does not fail.
func encodeHead(h cdschain.Head) []byte {
	data, _ := json.Marshal(h)
	return data
}

func (r *Replica) publicHeadLocked() cdschain.Head {
	return storeHead(r.cfg.Cluster, r.v2.publicState.Head.Seq, r.v2.publicState.Head.Hash)
}

func (r *Replica) privateHeadLocked() cdschain.Head {
	return storeHead(r.cfg.Cluster, r.v2.privatePrefix.Head.Seq, r.v2.privatePrefix.Head.Hash)
}

// pendingV2Locked reports whether the replica takes a genesis: it holds no pair, and its store holds no chain.
func (r *Replica) pendingV2Locked() bool {
	return !r.v2.founded() && !r.joining
}

func (r *Replica) v2RefusalLocked() error {
	switch {
	case !r.v2.founded():
		return errHoldsNoChain
	case !holdsSlot(r.v2.privatePrefix.Members, r.slot(), &r.member.PublicKey), !r.v2.acceptsOwnBuild():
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
	history, err := cdschain.PublicHistory{}.Extend(genesis)
	if err != nil {
		return chainPair{}, err
	}
	return chainPair{
		public:        []cdschain.Envelope{req.Public},
		publicState:   genesis,
		publicHistory: history,
		private:       req.Private,
		privatePrefix: prefix,
		own:           map[cdschain.TABuild]bool{},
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

// runV2 writes the held pair to the store, checks its own build and, while it holds no chain, looks for one in the
// store, every Gossip/2.
func (r *Replica) runV2(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.Gossip / 2)
	defer ticker.Stop()
	for {
		r.v2Writes.Lock()
		r.refreshV2(ctx)
		r.v2Writes.Unlock()
		r.checkBuildV2(ctx)
		r.findChain(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// refreshV2 writes a store that is behind the held pair forward, the public chain first. A head this replica did not
// write refuses service and halts nothing. It expects v2Writes held.
func (r *Replica) refreshV2(ctx context.Context) {
	r.mu.Lock()
	founded, st := r.v2.founded(), r.store
	r.mu.Unlock()
	if !founded {
		return
	}
	err := errNoStore
	if st != nil {
		err = r.writeForwardV2(ctx, st)
	}
	r.mu.Lock()
	r.v2.stored = err
	r.mu.Unlock()
}

// writeForwardV2 writes the held public chain to st, then the held private chain.
func (r *Replica) writeForwardV2(ctx context.Context, st Store) error {
	r.mu.Lock()
	public, private := r.heldChainsLocked(st)
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, r.cfg.StoreTimeout)
	defer cancel()
	if err := public.writeForward(ctx); err != nil {
		return err
	}
	return private.writeForward(ctx)
}

func (r *Replica) heldChainsLocked(st Store) (heldChain, heldChain) {
	public := heldChain{
		side:    cdschain.Public,
		entries: r.v2.public,
		head:    r.publicHeadLocked(),
		getHead: st.GetHead,
		casHead: st.CASHead,
		put:     st.PutEntry,
	}
	private := heldChain{
		side:    cdschain.Private,
		entries: r.v2.private,
		head:    r.privateHeadLocked(),
		getHead: st.GetPrivateHead,
		casHead: st.CASPrivateHead,
		put:     st.PutEntry,
	}
	return public, private
}

// writeForward puts the entries of c past the store's head of c, then swaps that head to c's.
func (c heldChain) writeForward(ctx context.Context) error {
	raw, err := c.getHead(ctx)
	if err != nil {
		return storeDown(err)
	}
	from, ok := c.writeFrom(raw)
	switch {
	case !ok:
		return errForeignHead
	case from == uint64(len(c.entries)):
		return nil
	}
	for _, e := range c.entries[from:] {
		if err := c.putEntry(ctx, e); err != nil {
			return storeDown(err)
		}
	}
	if err := c.casHead(ctx, raw, encodeHead(c.head)); err != nil {
		return storeDown(err)
	}
	slog.Info("Trust Authority store was behind this replica; wrote it forward", "public", c.side == cdschain.Public)
	return nil
}

func (c heldChain) putEntry(ctx context.Context, e cdschain.Envelope) error {
	data, err := e.Encode()
	if err != nil {
		return err
	}
	return c.put(ctx, e.Hash(c.side), data)
}

// writeFrom is the first seq of c to write past the store head raw, 0 when the store holds none (nil), and false when
// raw is not a head of c.
// INVARIANT: a head of c is exactly the bytes this replica writes for it; an empty head is not one.
func (c heldChain) writeFrom(raw []byte) (uint64, bool) {
	if raw == nil {
		return 0, true
	}
	var h cdschain.Head
	if cdschain.DecodeStrict(raw, &h) != nil || h.Seq >= uint64(len(c.entries)) {
		return 0, false
	}
	return h.Seq + 1, bytes.Equal(raw, encodeHead(c.headAt(h.Seq)))
}

func (c heldChain) headAt(seq uint64) cdschain.Head {
	return storeHead(c.head.Cluster, seq, c.entries[seq].Hash(c.side))
}

// storeDown logs err, which may name store keys, and returns a text that does not.
func storeDown(err error) error {
	slog.Warn("Trust Authority store call failed", "error", err)
	return errStoreDown
}

// checkBuildV2 judges this replica's attestation against each accepted build not judged yet; a check that errs leaves
// the build unjudged.
func (r *Replica) checkBuildV2(ctx context.Context) {
	for _, b := range r.unjudgedV2() {
		ok, err := r.cfg.SelfCheckBuild(ctx, b)
		if err != nil {
			slog.Warn("Trust Authority replica cannot check its own build yet", "error", err)
			continue
		}
		r.mu.Lock()
		r.v2.own[b] = ok
		r.mu.Unlock()
	}
}

func (r *Replica) unjudgedV2() []cdschain.TABuild {
	r.mu.Lock()
	defer r.mu.Unlock()
	var todo []cdschain.TABuild
	for _, b := range r.v2.publicState.AcceptedTA {
		if _, judged := r.v2.own[b]; !judged {
			todo = append(todo, b)
		}
	}
	return todo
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

func (r *Replica) servePublicEntry(w http.ResponseWriter, req *http.Request) {
	var entry cdschain.Envelope
	if readRequest(w, req, cdschain.MaxEntryBytes, &entry) {
		head, err := r.appendPublic(req.Context(), entry)
		reply(w, head, err)
	}
}

func (r *Replica) servePrivateEntry(w http.ResponseWriter, req *http.Request) {
	var entry cdschain.Envelope
	if readRequest(w, req, cdschain.MaxEntryBytes, &entry) {
		reply(w, nil, r.appendPrivate(req.Context(), entry))
	}
}

// appendPublic commits entry as the next public entry, or finds it held, and returns the public head at it.
func (r *Replica) appendPublic(ctx context.Context, entry cdschain.Envelope) (cdschain.Head, error) {
	r.v2Writes.Lock()
	defer r.v2Writes.Unlock()
	r.mu.Lock()
	chain, _, err := r.appendChainsLocked()
	state, history := r.v2.publicState, r.v2.publicHistory
	r.mu.Unlock()
	if err != nil {
		return cdschain.Head{}, err
	}
	if seq, held := chain.seqOf(entry); held {
		return chain.headAt(seq), nil
	}
	next, history, err := r.nextPublic(state, history, entry)
	if err != nil {
		return cdschain.Head{}, err
	}
	if chain, _, err = r.refreshedChains(ctx); err != nil {
		return cdschain.Head{}, err
	}
	head := storeHead(r.cfg.Cluster, next.Head.Seq, next.Head.Hash)
	return head, r.commitV2(ctx, chain, entry, head, func(p *chainPair) {
		p.public, p.publicState, p.publicHistory = append(p.public, entry), next, history
	})
}

// appendPrivate commits entry as the next private entry, a member entry citing the held public tip, or finds it held.
func (r *Replica) appendPrivate(ctx context.Context, entry cdschain.Envelope) error {
	r.v2Writes.Lock()
	defer r.v2Writes.Unlock()
	r.mu.Lock()
	_, chain, err := r.appendChainsLocked()
	history, prefix, tip := r.v2.publicHistory, r.v2.privatePrefix, r.v2.publicState.Head
	r.mu.Unlock()
	if err != nil {
		return err
	}
	if _, held := chain.seqOf(entry); held {
		return nil
	}
	next, err := nextMemberPrefix(history, prefix, tip, entry)
	if err != nil {
		return err
	}
	if _, chain, err = r.refreshedChains(ctx); err != nil {
		return err
	}
	head := storeHead(r.cfg.Cluster, next.Head.Seq, next.Head.Hash)
	return r.commitV2(ctx, chain, entry, head, func(p *chainPair) {
		p.private, p.privatePrefix = append(p.private, entry), next
	})
}

// appendChainsLocked returns the held public and private chains, or why the replica takes no entry.
func (r *Replica) appendChainsLocked() (heldChain, heldChain, error) {
	if err := r.v2RefusalLocked(); err != nil {
		return heldChain{}, heldChain{}, err
	}
	public, private := r.heldChainsLocked(r.store)
	return public, private, nil
}

// refreshedChains reads the store, then returns the held chains or why the replica takes no entry after that read.
func (r *Replica) refreshedChains(ctx context.Context) (heldChain, heldChain, error) {
	r.refreshV2(context.WithoutCancel(ctx))
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.appendChainsLocked()
}

// seqOf is the seq of the held entry of c that is exactly entry, signature included.
func (c heldChain) seqOf(entry cdschain.Envelope) (uint64, bool) {
	i := slices.IndexFunc(c.entries, entry.Equal)
	if i < 0 {
		return 0, false
	}
	return uint64(i), true
}

// nextPublic verifies entry after state, holds the keys after it to cfg.Writers, and returns the state and history
// after it.
func (r *Replica) nextPublic(state cdschain.PublicState, history cdschain.PublicHistory, entry cdschain.Envelope) (cdschain.PublicState, cdschain.PublicHistory, error) {
	next, err := state.Next(entry)
	if errors.Is(err, cdschain.ErrNotNext) {
		return cdschain.PublicState{}, cdschain.PublicHistory{}, errNotNextPublic
	}
	if err == nil && r.cfg.Writers != nil {
		err = r.cfg.Writers(keysOf(next.ActiveKeys))
	}
	if err == nil {
		history, err = history.Extend(next)
	}
	if err != nil {
		return cdschain.PublicState{}, cdschain.PublicHistory{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return next, history, nil
}

func keysOf(keys []cdschain.OperatorKey) []*ecdsa.PublicKey {
	out := make([]*ecdsa.PublicKey, len(keys))
	for i, key := range keys {
		out[i] = key.Key
	}
	return out
}

// nextMemberPrefix authorizes entry after prefix against tip, the tip of history, and returns the prefix after it.
// INVARIANT: a private refusal is one fixed text, so it names no private seq, hash or count.
func nextMemberPrefix(history cdschain.PublicHistory, prefix cdschain.PrivatePrefix, tip cdschain.PublicHead, entry cdschain.Envelope) (cdschain.PrivatePrefix, error) {
	// INVARIANT: one writer (ReplicaSlots 1): the held public tip is the authority; the swap checks the private head alone.
	heads := cdschain.ChainHeads{
		Public:  tip,
		Private: prefix.Head,
	}
	parsed, next, err := cdschain.AuthorizeAppend(history, prefix, heads, entry)
	if err == nil && !isMemberEntry(parsed) {
		err = errNotMember
	}
	if err != nil {
		slog.Info("Trust Authority replica refused a private entry", "audit", true, "reason", err)
		return cdschain.PrivatePrefix{}, errPrivateRefused
	}
	return next, nil
}

func isMemberEntry(entry cdschain.PrivateEntry) bool {
	_, isMember := entry.Payload.(cdschain.MemberAssignment)
	return isMember
}

// commitV2 puts entry and swaps c's store head from c's held head to head; apply makes the held pair take entry. After
// a swap that may have applied, the replica holds entry and refuses until a refresh writes its store forward.
func (r *Replica) commitV2(ctx context.Context, c heldChain, entry cdschain.Envelope, head cdschain.Head, apply func(*chainPair)) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.cfg.StoreTimeout)
	defer cancel()
	if err := c.putEntry(ctx, entry); err != nil {
		return entryNotPut(err)
	}
	err := c.casHead(ctx, encodeHead(c.head), encodeHead(head))
	r.mu.Lock()
	defer r.mu.Unlock()
	if errors.Is(err, ErrConflict) {
		r.v2.stored = errForeignHead
		return errForeignHead
	}
	apply(r.v2)
	if err != nil {
		slog.Warn("Trust Authority store head swap may have applied; the replica writes its store forward", "error", err)
		r.v2.stored = errStoreUnwritten
		return errWriteInDoubt
	}
	return nil
}

// entryNotPut is the answer to a PutEntry that failed with err; neither text names the entry's hash or size.
func entryNotPut(err error) error {
	if errors.Is(err, ErrEntryTooLarge) {
		return errEntryTooLarge
	}
	return storeDown(err)
}
