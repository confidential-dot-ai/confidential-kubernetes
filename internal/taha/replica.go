// Package taha is a Trust Authority replica of a fixed set in front of an untrusted
// store (docs/ta-ha.md): it verifies the chain, adopts newer verified heads
// from the store and its peers, writes the store forward, and halts on two
// entries at one seq. It persists nothing.
package taha

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
)

// Config is one replica's place in its set and the knobs of its rounds.
type Config struct {
	Cluster   string
	Endpoints []string
	// Self is this replica's slot; -1 learns it (Run, learnSlot).
	Self int
	// OperatorKeys are the launch file's: a genesis must be signed by one.
	OperatorKeys []*ecdsa.PublicKey
	// Gossip is T: a replica refuses without answers from a majority to
	// pings it sent within T.
	Gossip       time.Duration
	PeerTimeout  time.Duration
	StoreTimeout time.Duration
	// InputConfigMap opts into signed policy/routes input in the store namespace.
	InputConfigMap string
	WarnEntries    int
	WarnBytes      int64
	Mesh           *issuer.MeshCA
	// Peer reaches the other replicas for gossip, which member signatures
	// authenticate.
	Peer *http.Client
	// Attested admits only builds named by the pins. Each handoff needs
	// a fresh connection, attestation before reading the body and no replay.
	Attested func(armtls.Pins) (*http.Client, error)
	// SelfCheck reports whether this replica's own attestation passes one
	// build's pins; an error is "no answer", which evicts nothing.
	SelfCheck func(ctx context.Context, measurements string) (bool, error)
	// OnState is told every state the replica adopts, in chain order: it
	// runs under Replica.mu, so it must not call back into the replica.
	// While it fails for the held state, the replica serves nothing; each
	// store read retries it.
	OnState func(*cdschain.State) error
	// Validate checks an entry's payload beyond the chain's rules.
	Validate func(cdschain.Body) error
	// Attest is this replica's TEE evidence over 48 bytes of report data;
	// nil serves no mesh CA evidence.
	Attest func(ctx context.Context, reportData []byte) ([]byte, error)
	// Writers checks an operator key set before the replica holds a state
	// that names it: on every path that installs a chain, and on Submit
	// before this replica writes the entry to the store.
	Writers func([]*ecdsa.PublicKey) error
	// Anchor is the measured Trust Authority anchor; set, the replica holds
	// version 2 chains under it.
	Anchor *Anchor
	// SelfCheckBuild reports whether this replica's own attestation matches
	// a version 2 accepted build.
	SelfCheckBuild func(ctx context.Context, build cdschain.TABuild) (bool, error)
}

// Errors a write or a read maps to its HTTP status.
var (
	ErrUnavailable = errors.New("unconfirmed")
	ErrInvalid     = errors.New("invalid entry")
	// ErrMayHaveCommitted is a write after which the store may hold the entry.
	ErrMayHaveCommitted = errors.New("the write may have been applied")
)

// errNoStore refuses whatever reads the store before its credential arrives.
var errNoStore = fmt.Errorf("%w: the store is unreachable: no store credential yet", ErrUnavailable)

// Fork is two entries at one seq; the replica halts until a resolve.
type Fork struct {
	Seq    uint64        `json:"seq"`
	Mine   cdschain.Hash `json:"mine"`
	Theirs cdschain.Hash `json:"theirs"`
	Source string        `json:"source"`
}

type heard struct {
	key string
	at  time.Time
	seq uint64 // the head seq the pong named
}

// Replica is one Trust Authority replica's memory.
type Replica struct {
	cfg       Config
	member    *ecdsa.PrivateKey
	memberPEM string
	self      atomic.Int64 // the slot, -1 until learnt
	// v2Writes orders a version 2 replica's appends and store writes; it is taken before mu.
	v2Writes sync.Mutex

	// mu guards the fields below, the replica's memory, and is never held
	// across store, peer or attestation I/O, so a slow store, peer or
	// verifier never stalls reads or gossip answers. A caller copies what it
	// needs under mu, does the I/O, then applies the result in one locked
	// step that re-checks it against the memory as it is then: adopt
	// verifies entries after the current head, and the store itself orders
	// writes by its compare-and-swap on the head. A stale copy thus costs a
	// refusal or a retry, never a wrong state. Methods named *Locked expect
	// mu held.
	mu         sync.Mutex
	confirming singleflight.Group
	walking    singleflight.Group
	walkSem    chan struct{}
	store      Store
	storeGen   uint64
	credential []byte
	storeErr   string
	chain      []cdschain.Entry
	state      *cdschain.State // nil until genesis or a handoff
	heard      map[int]heard
	fork       *Fork
	dropped    map[cdschain.Hash]uint64
	done       []cdschain.Head // confirmed heads, ascending by seq
	own        map[string]bool // build measurements -> this replica's attestation passes them
	warned     [2]int64
	handing    map[int]bool
	// forwardFails failed write-forwards in a row; none is tried before
	// forwardAfter.
	forwardFails int
	forwardAfter time.Time
	// joining: holds no chain, but its store does; it is no genesis.
	joining bool
	// cut is the seq a resolve cut the chain at: the kept entry there may be
	// a done write, so the replica serves again only once it holds one.
	cut uint64
	// stateErr is OnState's error for the held state.
	stateErr error
	// policies indexes the allowlists of the chain's first indexed entries
	// by digest (Policy).
	policies map[string][]byte
	indexed  int
	// caEvidence is the newest mesh CA evidence (attestCA).
	caEvidence *published.CAEvidence
	// v2 is nil on a version 1 replica.
	v2 *chainPair
}

// New starts a pending replica with a fresh member key.
func New(cfg Config, store Store) (*Replica, error) {
	if err := validateInput(cfg, store); err != nil {
		return nil, err
	}
	if err := validateAnchor(cfg); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	memberPEM, err := cdschain.PublicKeyPEM(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	r := &Replica{
		cfg:       cfg,
		member:    key,
		memberPEM: memberPEM,
		walkSem:   make(chan struct{}, maxConcurrentWalks),
		store:     store,
		heard:     map[int]heard{},
		dropped:   map[cdschain.Hash]uint64{},
		own:       map[string]bool{},
		handing:   map[int]bool{},
	}
	if cfg.Anchor != nil {
		r.v2 = &chainPair{}
	}
	r.self.Store(int64(cfg.Self))
	return r, nil
}

func (r *Replica) setStoreLocked(st Store) {
	r.store = st
	r.storeGen++
}

func (r *Replica) slot() int { return int(r.self.Load()) }

// learnSlot asks every endpoint for its status and takes the slot whose
// answer names this replica's own member key, a fresh random key no other
// instance holds. The answer is not authenticated, and need not be: the
// host routes the endpoints, so it already decides which instance answers
// at a slot, and a giver hands a slot over only after an attested join at
// that slot's endpoint. A wrong slot costs availability, never the keys.
func (r *Replica) learnSlot(ctx context.Context) bool {
	for slot := range r.cfg.Endpoints {
		var s Status
		cctx, cancel := context.WithTimeout(ctx, r.cfg.PeerTimeout)
		err := Call(cctx, r.cfg.Peer, http.MethodGet, r.url(slot, StatusPath), nil, &s)
		cancel()
		if err == nil && s.Member == r.memberPEM {
			r.self.Store(int64(slot))
			slog.Info("Trust Authority replica learnt its slot", "slot", slot, "endpoint", r.cfg.Endpoints[slot])
			return true
		}
	}
	return false
}

// State is the held state, nil while pending.
func (r *Replica) State() *cdschain.State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// Policy returns the allowlist of a policy entry in the chain whose digest
// ("sha256:<hex>" of its canonical bytes) is digest, so any replica answers
// for an allowlist a leaf was stamped under before it started.
// Each entry is decoded once, on the first lookup after it is adopted.
func (r *Replica) Policy(digest string) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.policies == nil {
		r.policies = map[string][]byte{}
	}
	for ; r.indexed < len(r.chain); r.indexed++ {
		var p cdschain.Policy
		b, err := r.chain[r.indexed].Decode()
		if err != nil || b.Type != cdschain.TypePolicy || cdschain.DecodeStrict(b.Payload, &p) != nil {
			continue
		}
		sum := sha256.Sum256(p.Allowlist)
		r.policies["sha256:"+hex.EncodeToString(sum[:])] = p.Allowlist
	}
	allowlist, ok := r.policies[digest]
	return allowlist, ok
}

// Identity is the chain identity this replica answers a client pinning pin
// with (C-ID): pin itself when its chain holds that entry ("<seq>:<hash>"),
// else its genesis hash; "" with no chain.
func (r *Replica) Identity(pin string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == nil {
		return ""
	}
	if h, err := cdschain.ParsePin(pin); err == nil && r.holdsLocked(h) {
		return pin
	}
	return r.state.Genesis.String()
}

func majority(n int) int { return n/2 + 1 }

// refusalLocked is why the replica serves nothing now, nil when it serves.
func (r *Replica) refusalLocked() error {
	if r.v2 != nil {
		return r.v2RefusalLocked()
	}
	switch {
	case r.state == nil:
		return fmt.Errorf("%w: the replica holds no chain yet", ErrUnavailable)
	case r.stateErr != nil:
		return fmt.Errorf("%w: the Trust Authority cannot serve head %d: %w", ErrUnavailable, r.state.Head.Seq, r.stateErr)
	case r.fork != nil && r.fork.Seq == 0:
		return fmt.Errorf("%w: halted: %s holds a different genesis; re-root under a new cluster ID", ErrUnavailable, r.fork.Source)
	case r.fork != nil:
		return fmt.Errorf("%w: halted: two entries at seq %d (%s, %s from %s); resolve the fork", ErrUnavailable, r.fork.Seq, r.fork.Mine, r.fork.Theirs, r.fork.Source)
	case r.state.Members[r.slot()] != r.memberPEM:
		return fmt.Errorf("%w: this replica is not the member of slot %d", ErrUnavailable, r.slot())
	case r.ownBuildVersionLocked() == "":
		return fmt.Errorf("%w: this replica's build is not accepted at head %d", ErrUnavailable, r.state.Head.Seq)
	case !r.majorityHeardLocked():
		return fmt.Errorf("%w: no gossip from enough replicas within %v", ErrUnavailable, r.cfg.Gossip)
	case r.state.Head.Seq < r.cut:
		return fmt.Errorf("%w: a resolve cut the chain at seq %d; it serves again once it holds the kept entry", ErrUnavailable, r.cut)
	}
	return nil
}

// storeRefusalLocked is why the store keeps the replica from serving, as its
// last read found it; empty when that read succeeded.
func (r *Replica) storeRefusalLocked() string {
	if r.store == nil {
		return errNoStore.Error()
	}
	return r.storeErr
}

// memberAheadSeqLocked is the highest head seq a current member's pong named
// within T, if it is above read, the seq of a store head the caller's own
// read verified; else 0.
func (r *Replica) memberAheadSeqLocked(read uint64) uint64 {
	ahead := uint64(0)
	for slot, h := range r.heard {
		if h.key == r.state.Members[slot] && time.Since(h.at) < r.cfg.Gossip && h.seq > read {
			ahead = max(ahead, h.seq)
		}
	}
	return ahead
}

// majorityHeardLocked reports whether a majority, counting self, answered a
// ping sent within T.
func (r *Replica) majorityHeardLocked() bool {
	recent := 1
	for slot, h := range r.heard {
		if h.key == r.state.Members[slot] && time.Since(h.at) < r.cfg.Gossip {
			recent++
		}
	}
	return recent >= majority(len(r.cfg.Endpoints))
}

// ownBuildVersionLocked is the version of an accepted build this replica's own
// attestation passes, "" when none does.
func (r *Replica) ownBuildVersionLocked() string {
	for _, b := range r.state.Accepted {
		if r.own[b.Measurements] {
			return b.Version
		}
	}
	return ""
}

// Current refreshes from the store and returns the state the replica
// serves: the store read comes first, every check after it.
func (r *Replica) Current(ctx context.Context) (*cdschain.State, error) {
	if _, err := r.refresh(ctx); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.refusalLocked(); err != nil {
		return nil, err
	}
	return r.state, nil
}

// refresh reads the store's head and reconciles: adopt a newer verified
// chain, write a store that is behind forward, halt on another branch. It
// returns the head bytes the store now holds.
func (r *Replica) refresh(ctx context.Context) ([]byte, error) {
	raw, _, err := r.refreshRead(ctx)
	return raw, err
}

// refreshRead is refresh, with the seq reconcileRead returns.
func (r *Replica) refreshRead(ctx context.Context) ([]byte, uint64, error) {
	r.mu.Lock()
	st, storeGen, state := r.store, r.storeGen, r.state
	r.mu.Unlock()
	if state == nil {
		return nil, 0, fmt.Errorf("%w: the replica holds no chain yet", ErrUnavailable)
	}
	if st == nil {
		return nil, 0, errNoStore
	}
	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, r.cfg.StoreTimeout)
	defer cancel()
	var read uint64
	raw, err := st.GetHead(ctx)
	if err == nil {
		raw, read, err = r.reconcileRead(ctx, st, storeGen, raw)
	}
	switch {
	case errors.Is(err, ErrHalted):
		r.mu.Lock()
		err = fmt.Errorf("%w: %w", ErrHalted, r.refusalLocked())
		r.mu.Unlock()
	case err != nil && !errors.Is(err, ErrUnavailable):
		err = fmt.Errorf("%w: the store is unreachable: %w", ErrUnavailable, err)
	}
	r.mu.Lock()
	if r.stateErr != nil {
		r.tellStateLocked()
	}
	switch was := r.storeErr; {
	case err == nil:
		r.storeErr = ""
	case caller.Err() != nil && errors.Is(err, caller.Err()):
		// The caller gave up: that says nothing about the store.
	default:
		if r.storeErr = err.Error(); r.storeErr != was {
			slog.Error("Trust Authority replica refuses: the store read failed", "error", err)
		}
	}
	r.mu.Unlock()
	return raw, read, err
}

// reconcileRead reconciles this replica with the store head raw and returns
// the last head bytes this replica observed or wrote forward, plus the seq of
// the head the store held when read if it verified (0 for an empty store or a
// dropped branch; a head this replica wrote forward is not what the store
// held).
func (r *Replica) reconcileRead(ctx context.Context, st Store, storeGen uint64, raw []byte) ([]byte, uint64, error) {
	if raw == nil {
		// An empty store: wiped, or before entry 0 (written create-if-absent).
		out, err := r.writeForward(ctx, st, nil, 0)
		return out, 0, err
	}
	var h cdschain.Head
	if err := cdschain.DecodeStrict(raw, &h); err != nil || h.V != cdschain.Version || h.Cluster != r.cfg.Cluster {
		return nil, 0, fmt.Errorf("%w: the Trust Authority store names a head that does not verify", ErrUnavailable)
	}
	r.mu.Lock()
	held, from := r.state.Head, r.walkFromLocked(h.Seq)
	inChain := r.holdsLocked(h)
	r.mu.Unlock()
	switch {
	case inChain && h.Seq == held.Seq:
		return raw, h.Seq, nil
	case inChain:
		out, err := r.writeForward(ctx, st, raw, h.Seq+1)
		return out, h.Seq, err
	}
	entries, err := r.walkStore(ctx, st, storeGen, h, from)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: the Trust Authority store names a head that does not verify: %w", ErrUnavailable, err)
	}
	if err := r.adopt(entries, "the store"); errors.Is(err, errDropped) {
		// The store is on a branch a resolve dropped: write ours over it.
		out, err := r.writeForward(ctx, st, raw, from)
		return out, 0, err
	} else if errors.Is(err, ErrInvalid) {
		// The store's entry is refused, not the caller's: a write waits.
		return nil, 0, fmt.Errorf("%w: the Trust Authority store holds an entry this replica refuses: %v", ErrUnavailable, err)
	} else if err != nil {
		return nil, 0, err
	}
	return raw, h.Seq, nil
}

// walkFromLocked is the lowest seq a fetch of a head at seq must start at to
// meet this replica's chain, or a branch a resolve dropped.
func (r *Replica) walkFromLocked(seq uint64) uint64 {
	from := min(seq, r.state.Head.Seq+1)
	for _, s := range r.dropped {
		from = min(from, s)
	}
	return from
}

// holdsLocked: this replica's chain holds h's entry.
func (r *Replica) holdsLocked(h cdschain.Head) bool {
	return h.Seq < uint64(len(r.chain)) && r.chain[h.Seq].Hash() == h.Hash
}

func (r *Replica) hashAtLocked(seq uint64) cdschain.Hash {
	if seq >= uint64(len(r.chain)) {
		return cdschain.Hash{}
	}
	return r.chain[seq].Hash()
}

// maxWalk bounds one walk down the store's prev links: a head that
// claims any seq costs at most this many reads and their bytes.
const (
	maxWalk            = 4096
	maxWalkBytes       = 64 << 20
	maxConcurrentWalks = 2
)

func (r *Replica) walkStore(ctx context.Context, st Store, storeGen uint64, h cdschain.Head, from uint64) ([]cdschain.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.cfg.StoreTimeout <= 0 {
		return r.runBoundedWalk(ctx, st, h, from)
	}
	key := fmt.Sprintf("%d:%d:%s:%d", storeGen, h.Seq, h.Hash, from)
	ch := r.walking.DoChan(key, func() (any, error) {
		walkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.cfg.StoreTimeout)
		defer cancel()
		return r.runBoundedWalk(walkCtx, st, h, from)
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return slices.Clone(res.Val.([]cdschain.Entry)), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *Replica) runBoundedWalk(ctx context.Context, st Store, h cdschain.Head, from uint64) ([]cdschain.Entry, error) {
	select {
	case r.walkSem <- struct{}{}:
		defer func() { <-r.walkSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return walk(ctx, st, h, from, r.meets)
}

// meets: the entry at seq whose prev is prev follows this replica's chain.
func (r *Replica) meets(seq uint64, prev cdschain.Hash) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return seq > 0 && r.holdsLocked(cdschain.Head{Seq: seq - 1, Hash: prev})
}

// walk reads the entries from h down by their prev links, in chain order,
// to seq from or to the first that meets the chain, whichever comes first.
// Each one must be at the seq its successor names.
func walk(ctx context.Context, st Store, h cdschain.Head, from uint64, meets func(seq uint64, prev cdschain.Hash) bool) ([]cdschain.Entry, error) {
	var out []cdschain.Entry
	want, seq, size := h.Hash, h.Seq, 0
	for {
		if len(out) == maxWalk {
			return nil, fmt.Errorf("the store head is more than %d entries or %d bytes ahead", maxWalk, maxWalkBytes)
		}
		e, b, n, err := fetchWalkEntry(ctx, st, want, seq, maxWalkBytes-size)
		if err != nil {
			return nil, err
		}
		out, size = append(out, e), size+n
		if seq == from || meets(seq, b.Prev) {
			slices.Reverse(out)
			return out, nil
		}
		want, seq = b.Prev, seq-1
	}
}

func fetchWalkEntry(ctx context.Context, st Store, want cdschain.Hash, seq uint64, remaining int) (cdschain.Entry, cdschain.Body, int, error) {
	data, err := st.GetEntry(ctx, want)
	if err != nil {
		return cdschain.Entry{}, cdschain.Body{}, 0, err
	}
	if data == nil {
		return cdschain.Entry{}, cdschain.Body{}, 0, fmt.Errorf("the store holds no entry %s", want)
	}
	if len(data) > remaining {
		return cdschain.Entry{}, cdschain.Body{}, 0, fmt.Errorf("the store head is more than %d entries or %d bytes ahead", maxWalk, maxWalkBytes)
	}
	e, err := cdschain.ParseEntry(data)
	if err != nil {
		return cdschain.Entry{}, cdschain.Body{}, 0, err
	}
	b, err := e.Decode()
	if err != nil || e.Hash() != want || b.Seq != seq {
		return cdschain.Entry{}, cdschain.Body{}, 0, fmt.Errorf("the store's entry %s is not the entry at seq %d", want, seq)
	}
	return e, b, len(data), nil
}

var (
	errDropped = errors.New("on a branch a resolve dropped")
	// ErrHalted is a replica halted on a fork.
	ErrHalted = errors.New("halted on a fork")
)

// adopt takes entries in chain order that meet this replica's chain. An
// entry at a seq it holds must be the one it holds, else the replica halts;
// a newer one must verify after its head.
func (r *Replica) adopt(entries []cdschain.Entry, source string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	defer func() {
		if changed {
			r.adoptedLocked()
		}
	}()
	for _, e := range entries {
		b, err := e.Decode()
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalid, source, err)
		}
		hash := e.Hash()
		if _, ok := r.dropped[hash]; ok {
			return errDropped
		}
		if b.Seq <= r.state.Head.Seq {
			if r.hashAtLocked(b.Seq) != hash {
				r.haltLocked(Fork{Seq: b.Seq, Mine: r.hashAtLocked(b.Seq), Theirs: hash, Source: source})
				return ErrHalted
			}
			continue
		}
		next, err := r.state.Apply(e)
		if errors.Is(err, cdschain.ErrNotNext) {
			r.haltLocked(Fork{Seq: r.state.Head.Seq, Mine: r.state.Head.Hash, Theirs: b.Prev, Source: source})
			return ErrHalted
		}
		if err == nil {
			err = r.writersAllowed(next)
		}
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalid, source, err)
		}
		r.chain, r.state, changed = append(r.chain, e), next, true
	}
	return nil
}

func (r *Replica) haltLocked(f Fork) {
	if r.fork == nil {
		r.fork = &f
		slog.Error("Trust Authority replica HALTED; issuance and writes stop until an operator resolves the fork", "reason", r.refusalLocked())
	}
}

// writersAllowed holds the operator keys of next to cfg.Writers. It runs
// after every entry, which costs less than decoding one to learn its type.
func (r *Replica) writersAllowed(next *cdschain.State) error {
	if r.cfg.Writers == nil {
		return nil
	}
	if err := r.cfg.Writers(next.OperatorKeys); err != nil {
		return fmt.Errorf("the operator keys after entry %d: %w", next.Head.Seq, err)
	}
	return nil
}

// verify is cdschain.Verify with every operator key set held to cfg.Writers
// before it authorizes a successor.
func (r *Replica) verify(entries []cdschain.Entry) (*cdschain.State, error) {
	if len(entries) == 0 {
		return nil, errors.New("empty chain")
	}
	var s *cdschain.State
	for i, e := range entries {
		var err error
		if i == 0 {
			s, err = cdschain.VerifyGenesis(e)
		} else {
			s, err = s.Apply(e)
		}
		if err == nil {
			err = r.writersAllowed(s)
		}
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

// adoptedLocked tells the Trust Authority the new state and warns as the chain grows
// (v1 never prunes it).
func (r *Replica) adoptedLocked() {
	s := r.state
	for i, size := range []int64{int64(s.Entries), s.Bytes} {
		limit := []int64{int64(r.cfg.WarnEntries), r.cfg.WarnBytes}[i]
		if limit > 0 && size/limit > r.warned[i] {
			r.warned[i] = size / limit
			slog.Error("Trust Authority chain passed its size warning; v1 never prunes it", "entries", s.Entries, "bytes", s.Bytes)
		}
	}
	r.tellStateLocked()
}

// tellStateLocked tells OnState the held state.
func (r *Replica) tellStateLocked() {
	if r.cfg.OnState == nil {
		return
	}
	err := r.cfg.OnState(r.state)
	if err != nil && (r.stateErr == nil || err.Error() != r.stateErr.Error()) {
		slog.Error("Trust Authority replica refuses: the Trust Authority cannot serve the chain's head", "head", r.state.Head.Seq, "error", err)
	}
	r.stateErr = err
}

// writeForward puts this replica's entries from seq from on and moves the
// store's head from old to its own, every forwardBatch entries, so a
// re-seed cut short by the store timeout keeps what it wrote. A lost race
// is left to the next read. After a failure it backs off (forwardBackoff,
// doubling to maxForwardBackoff) instead of retrying on every read.
func (r *Replica) writeForward(ctx context.Context, st Store, old []byte, from uint64) ([]byte, error) {
	r.mu.Lock()
	if wait := time.Until(r.forwardAfter); wait > 0 {
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: the Trust Authority store is behind this replica; writing it forward again in %s", ErrUnavailable, wait.Round(time.Millisecond))
	}
	entries, head := slices.Clone(r.chain[min(from, uint64(len(r.chain))):]), r.state.Head
	r.mu.Unlock()
	raw, err := forward(ctx, st, old, entries, head)
	r.mu.Lock()
	if err != nil {
		r.forwardFails++
		r.forwardAfter = time.Now().Add(min(forwardBackoff<<min(r.forwardFails-1, 8), maxForwardBackoff))
	} else {
		r.forwardFails = 0
	}
	r.mu.Unlock()
	if err == nil && !bytes.Equal(raw, old) {
		slog.Warn("Trust Authority store was behind this replica; wrote it forward", "store_head_from", from, "head", head.Seq)
	}
	return raw, err
}

const (
	forwardBatch      = 64
	forwardBackoff    = 250 * time.Millisecond
	maxForwardBackoff = 10 * time.Second
)

// forward puts entries, which end at head, and moves the store's head from
// old to head, and to the entry ending each full batch on the way. It
// returns the head bytes the store holds, old if another writer moved it.
func forward(ctx context.Context, st Store, old []byte, entries []cdschain.Entry, head cdschain.Head) ([]byte, error) {
	cas := func(at cdschain.Head) (bool, error) {
		next, err := json.Marshal(at)
		if err == nil {
			err = st.CASHead(ctx, old, next)
		}
		if errors.Is(err, ErrConflict) {
			return false, nil
		}
		if err == nil {
			old = next
		}
		return err == nil, err
	}
	for i, e := range entries {
		data, err := e.Encode()
		if err == nil {
			err = st.PutEntry(ctx, e.Hash(), data)
		}
		if err != nil {
			return nil, err
		}
		if (i+1)%forwardBatch == 0 && i+1 < len(entries) {
			// INVARIANT: the store's head names an entry whose whole chain
			// the store holds: every entry up to it is put before it.
			at := head
			at.Seq, at.Hash = head.Seq-uint64(len(entries)-1-i), e.Hash()
			moved, err := cas(at)
			if err != nil {
				return nil, err
			}
			if !moved {
				return old, nil
			}
		}
	}
	if _, err := cas(head); err != nil {
		return nil, err
	}
	return old, nil
}

// Submit writes or freshly confirms an operator's entry; the replica must be serving.
func (r *Replica) Submit(ctx context.Context, e cdschain.Entry) (cdschain.Head, bool, error) {
	return r.commit(ctx, func(*cdschain.State) (cdschain.Entry, error) { return e, nil }, true)
}

// swap verifies entry(state), for the state at the store's head, after that
// head and moves the store's head to it; with serving, only while the
// replica serves, checked after the store read. A lost compare-and-swap
// is retried after a fresh read, so 409 means the verified head moved past
// the entry's prev, not that the store's bytes did. An entry built from the
// state it follows (a giver's member entry) never meets a 409. An exact
// accepted entry returns its original head without another store write.
func (r *Replica) swap(ctx context.Context, entry func(*cdschain.State) (cdschain.Entry, error), serving bool) (cdschain.Head, cdschain.Entry, error) {
	var e cdschain.Entry
	// heldIn is the store a secret entry's value was last found in.
	var heldIn Store
	for attempt := 1; ; attempt++ {
		raw, readSeq, err := r.refreshRead(ctx)
		if err != nil {
			return cdschain.Head{}, e, err
		}
		// What the store held when this write read it, not a head another
		// read left behind or this replica then wrote forward, says
		// whether a member is ahead of the store.
		var read cdschain.Head
		if raw != nil {
			if err := cdschain.DecodeStrict(raw, &read); err != nil {
				return cdschain.Head{}, e, fmt.Errorf("%w: the store head this replica read: %w", ErrUnavailable, err)
			}
		}
		r.mu.Lock()
		state, halted, st, ahead := r.state, r.fork != nil, r.store, r.memberAheadSeqLocked(readSeq)
		var notServing error
		if serving && !halted {
			notServing = r.refusalLocked()
		}
		r.mu.Unlock()
		if halted {
			return cdschain.Head{}, e, fmt.Errorf("%w: %w", ErrUnavailable, ErrHalted)
		}
		if notServing != nil {
			return cdschain.Head{}, e, notServing
		}
		if ahead > 0 && (read == state.Head || readSeq != read.Seq) {
			// The store may withhold from this replica: a write on it could
			// take a seq the set already took (a fork, then a halt). A head
			// adopted since an unrepaired read is read again below instead.
			return cdschain.Head{}, e, fmt.Errorf("%w: a member gossiped head %d, above the store head this replica read", ErrUnavailable, ahead)
		}
		if read != state.Head {
			// INVARIANT: an entry follows the head the store is swapped
			// from. A repair that lost its swap, or a chain adopted since
			// the read, leaves the two apart: read again.
			if attempt < 3 {
				continue
			}
			return cdschain.Head{}, e, fmt.Errorf("%w: the store head %d is not this replica's head %d", ErrUnavailable, read.Seq, state.Head.Seq)
		}
		if e, err = entry(state); err != nil {
			return cdschain.Head{}, e, err
		}
		b, derr := e.Decode()
		if derr == nil && b.Seq > 0 { // a resubmitted genesis stays a 409
			r.mu.Lock()
			accepted := b.Seq < uint64(len(r.chain)) &&
				bytes.Equal(r.chain[b.Seq].Body, e.Body) && r.chain[b.Seq].Sig == e.Sig
			r.mu.Unlock()
			if accepted {
				return cdschain.Head{
					V:       b.V,
					Cluster: b.Cluster,
					Seq:     b.Seq,
					Hash:    e.Hash(),
				}, e, nil
			}
		}
		next, err := state.Apply(e)
		if errors.Is(err, cdschain.ErrNotNext) && derr == nil && b.Seq > state.Head.Seq+1 {
			// The entry follows a head this replica has not reached: it is
			// behind, which says nothing about the head having moved.
			return cdschain.Head{}, e, fmt.Errorf("%w: this replica is behind head %d the entry follows", ErrUnavailable, b.Seq-1)
		}
		if errors.Is(err, cdschain.ErrNotNext) {
			return cdschain.Head{}, e, fmt.Errorf("%w: %w; re-read the head and resubmit", ErrConflict, err)
		}
		if err == nil && r.cfg.Validate != nil {
			if err = derr; err == nil {
				err = r.cfg.Validate(b)
			}
		}
		if err == nil {
			err = r.writersAllowed(next)
		}
		if err != nil {
			return cdschain.Head{}, e, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		// Only for an entry that verified, and in the store the head moves in.
		if heldIn != st {
			read, err := r.secretHeld(ctx, st, b)
			if err != nil {
				return cdschain.Head{}, e, err
			}
			if heldIn = st; read {
				// The read took time the checks above did not count: make
				// them again, which is no retry of a lost swap.
				attempt--
				continue
			}
		}
		data, err := e.Encode()
		if err != nil {
			return cdschain.Head{}, e, err
		}
		head, _ := json.Marshal(next.Head)
		sctx, cancel := context.WithTimeout(ctx, r.cfg.StoreTimeout)
		switch err = st.PutEntry(sctx, e.Hash(), data); {
		case err == nil:
			err = st.CASHead(sctx, raw, head)
		case errors.Is(err, ErrEntryTooLarge):
			// No retry stores it: the writer is refused, not asked to wait.
			cancel()
			return cdschain.Head{}, e, fmt.Errorf("%w: %w", ErrInvalid, err)
		default:
			err = fmt.Errorf("%w: the store is unreachable: %w", ErrUnavailable, err)
		}
		cancel()
		switch {
		case errors.Is(err, ErrConflict) && attempt < 3:
			continue
		case errors.Is(err, ErrConflict):
			return cdschain.Head{}, e, fmt.Errorf("%w: the store head keeps moving", ErrUnavailable)
		case errors.Is(err, ErrUnavailable):
			return cdschain.Head{}, e, err
		case err != nil:
			return next.Head, e, fmt.Errorf("%w: %w", ErrMayHaveCommitted, err)
		}
		return next.Head, e, nil
	}
}

// commit swaps an entry in (swap), or confirms an exact accepted entry.
// It is done (true) only when a majority, counting self, holds it after one
// round.
func (r *Replica) commit(ctx context.Context, entry func(*cdschain.State) (cdschain.Entry, error), serving bool) (cdschain.Head, bool, error) {
	next, e, err := r.swap(ctx, entry, serving)
	if err != nil {
		return next, false, err
	}
	if err := r.adopt([]cdschain.Entry{e}, "this replica's write"); err != nil {
		return next, false, nil
	}
	// Only overlapping confirmations of the exact artifact share a round.
	round := r.confirming.DoChan(e.Hash().String()+":"+e.Sig, func() (any, error) {
		return r.round(ctx), nil
	})
	var heads map[int]cdschain.Head
	select {
	case result := <-round:
		heads = result.Val.(map[int]cdschain.Head)
	case <-ctx.Done():
		return next, false, ctx.Err()
	}
	holders := 1
	for _, h := range heads {
		if h.Seq >= next.Seq {
			holders++
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	confirmed := holders >= majority(len(r.cfg.Endpoints)) && r.fork == nil && r.holdsLocked(next)
	// A newer confirmed head already protects its entire prefix from Resolve.
	if confirmed && (len(r.done) == 0 || r.done[len(r.done)-1].Seq < next.Seq) {
		r.done = append(r.done, next)
	}
	return next, confirmed, nil
}

// Resolve settles a fork at seq: a replica holding drop there drops its
// entries from seq on; every replica (also one behind seq) then ignores
// drop's branch and clears its halt. The caller (the operator CLI) has
// checked that nothing dropped was answered done.
func (r *Replica) Resolve(seq uint64, keep, drop cdschain.Hash) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == nil {
		return fmt.Errorf("%w: the replica holds no chain yet", ErrUnavailable)
	}
	if seq == 0 {
		return fmt.Errorf("%w: the genesis cannot be dropped; re-root instead", ErrInvalid)
	}
	// A replica holding the dropped entry drops it, whether or not it saw
	// the kept one; one holding a third entry at seq refuses (an operator
	// typo, or a fork this resolution does not settle).
	if held := r.hashAtLocked(seq); keep == drop || (held != drop && held != keep && held != (cdschain.Hash{})) {
		return fmt.Errorf("%w: the resolution names neither entry this replica holds at seq %d", ErrInvalid, seq)
	}
	holdsDrop := r.holdsLocked(cdschain.Head{Seq: seq, Hash: drop})
	for _, d := range r.done {
		if d.Seq >= seq && holdsDrop {
			return fmt.Errorf("%w: this replica answered a write done at seq %d on the dropped branch", ErrInvalid, d.Seq)
		}
	}
	if holdsDrop {
		for _, e := range r.chain[seq:] {
			r.dropped[e.Hash()] = seq
		}
		state, err := r.verify(r.chain[:seq])
		if err != nil {
			return err
		}
		r.chain, r.state, r.cut = r.chain[:seq], state, seq
		r.policies, r.indexed = nil, 0
		r.adoptedLocked()
	}
	r.dropped[drop] = seq
	r.fork = nil
	slog.Warn("Trust Authority fork resolved by the operator", "audit", true, "seq", seq, "dropped", drop)
	return nil
}
