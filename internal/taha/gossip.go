package taha

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// Note is one gossip message, a ping or its pong, signed with the sender's
// member key. A ping asks for the entries from From on; a pong echoes the
// ping's nonce and carries them.
type Note struct {
	Cluster string        `json:"cluster"`
	Slot    int           `json:"slot"`
	Nonce   string        `json:"nonce"`
	Head    cdschain.Head `json:"head"`
	From    uint64        `json:"from"`
	// Pending is a replica that holds no chain: a giver hands it the keys.
	Pending bool `json:"pending,omitempty"`
}

// Gossip is a signed note and, in a pong, the entries it asked for.
type Gossip struct {
	Note    cdschain.Entry   `json:"note"`
	Entries []cdschain.Entry `json:"entries,omitempty"`
}

// maxGossipEntries bounds the entries one pong carries.
const maxGossipEntries = 4 << 20

func (r *Replica) sign(n Note) (Gossip, error) {
	body, err := json.Marshal(n)
	if err != nil {
		return Gossip{}, err
	}
	note := cdschain.Body{Cluster: r.cfg.Cluster, Type: "gossip", Payload: body}
	e, err := cdschain.Sign(r.member, note)
	return Gossip{Note: e}, err
}

// open decodes a note, verified under key; "" only reads a pending
// replica's claim, which the handoff then checks by attestation.
func open(g Gossip, key string) (Note, error) {
	var n Note
	if key != "" {
		pub, err := cdschain.ParseKey(key)
		if err == nil {
			err = g.Note.VerifySignature([]*ecdsa.PublicKey{pub})
		}
		if err != nil {
			return n, err
		}
	}
	b, err := g.Note.Decode()
	if err == nil {
		err = cdschain.DecodeStrict(b.Payload, &n)
	}
	return n, err
}

// round pings every other slot once and returns, by slot, the heads of the
// members whose pong came back within T and is consistent with this
// replica's chain after it adopted what the pong carried.
func (r *Replica) round(ctx context.Context) map[int]cdschain.Head {
	ping, ok := r.ping()
	if !ok {
		return nil
	}
	signed, err := r.sign(ping)
	if err != nil {
		return nil
	}
	type pong struct {
		slot int
		head cdschain.Head
		ok   bool
	}
	pongs := make(chan pong, len(r.cfg.Endpoints))
	asked := 0
	for slot := range r.cfg.Endpoints {
		if slot == r.slot() {
			continue
		}
		asked++
		go func() {
			h, ok := r.exchange(ctx, slot, signed, ping.Nonce)
			pongs <- pong{slot: slot, head: h, ok: ok}
		}()
	}
	heads := map[int]cdschain.Head{}
	for range asked {
		if p := <-pongs; p.ok {
			heads[p.slot] = p.head
		}
	}
	return heads
}

// ping is this round's note, false while the replica holds no chain.
func (r *Replica) ping() (Note, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == nil {
		return Note{}, false
	}
	return Note{
		Cluster: r.cfg.Cluster,
		Slot:    r.slot(),
		Nonce:   rand.Text(),
		Head:    r.state.Head,
		From:    r.walkFromLocked(r.state.Head.Seq + 1),
	}, true
}

func (r *Replica) exchange(ctx context.Context, slot int, ping Gossip, nonce string) (cdschain.Head, bool) {
	sent := time.Now()
	ctx, cancel := context.WithTimeout(ctx, min(r.cfg.Gossip, r.cfg.PeerTimeout))
	defer cancel()
	var pong Gossip
	if err := Call(ctx, r.cfg.Peer, http.MethodPost, r.url(slot, GossipPath), ping, &pong); err != nil {
		slog.Debug("Trust Authority gossip: no answer", "slot", slot, "error", err)
		return cdschain.Head{}, false
	}
	if claimed, err := open(pong, ""); err == nil && claimed.Pending {
		go r.handoff(context.WithoutCancel(ctx), slot)
		return cdschain.Head{}, false
	}
	key := r.State().Members[slot]
	n, err := open(pong, key)
	// Only an answer to this round's ping counts; the call's timeout
	// is at most T from sending it.
	if err != nil || n.Cluster != r.cfg.Cluster || n.Slot != slot || n.Nonce != nonce {
		return cdschain.Head{}, false
	}
	if err := r.learn(n.Head, pong.Entries, fmt.Sprintf("the replica of slot %d", slot)); err != nil {
		return cdschain.Head{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.heard[slot] = heard{key: key, at: sent, seq: n.Head.Seq}
	return n.Head, true
}

// learn takes a member's head and the entries it sent: it adopts them, and
// the head must then be in this replica's chain. A head at a seq it holds
// with another hash is a fork.
func (r *Replica) learn(h cdschain.Head, entries []cdschain.Entry, source string) error {
	if err := r.adopt(entries, source); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.holdsLocked(h):
		return nil
	case h.Seq <= r.state.Head.Seq && len(r.dropped) == 0:
		r.haltLocked(Fork{Seq: h.Seq, Mine: r.hashAtLocked(h.Seq), Theirs: h.Hash, Source: source})
		return ErrHalted
	}
	return errors.New("the head is not in this replica's chain")
}

// HandleGossip answers a member's ping: it learns from the pinger's head
// through the store, then answers its own head and the entries asked for.
func (r *Replica) HandleGossip(ctx context.Context, ping Gossip) (Gossip, error) {
	r.mu.Lock()
	state := r.state
	r.mu.Unlock()
	if state == nil {
		return r.sign(Note{Cluster: r.cfg.Cluster, Slot: r.slot(), Pending: true})
	}
	claimed, err := open(ping, "")
	if err != nil || claimed.Slot < 0 || claimed.Slot >= len(state.Members) {
		return Gossip{}, fmt.Errorf("%w: gossip from no slot", ErrInvalid)
	}
	n, err := open(ping, state.Members[claimed.Slot])
	if err != nil || n.Cluster != r.cfg.Cluster {
		return Gossip{}, fmt.Errorf("%w: gossip not signed by the member of slot %d", ErrInvalid, claimed.Slot)
	}
	if n.Head.Seq > state.Head.Seq {
		// The pinger wrote it through the store; a withheld store leaves
		// this replica behind, and the pinger then does not count it.
		_, _ = r.refresh(ctx)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	pong := Gossip{}
	size := 0
	from := n.From
	if r.holdsLocked(n.Head) {
		// The pinger's chain is this one up to its head.
		from = n.Head.Seq + 1
	}
	for _, e := range r.chain[min(from, uint64(len(r.chain))):] {
		if size += len(e.Body) + len(e.Sig); size > maxGossipEntries && len(pong.Entries) > 0 {
			break
		}
		pong.Entries = append(pong.Entries, e)
	}
	signed, err := r.sign(Note{Cluster: r.cfg.Cluster, Slot: r.slot(), Nonce: n.Nonce, Head: r.state.Head})
	signed.Entries = pong.Entries
	return signed, err
}

// Run gossips every T/2, so a pong answered within the window renews
// freshness before the previous one expires; a round waiting on a slow peer
// never delays the next. It also reads the store, so an idle replica still
// writes it forward and notices another chain in it.
func (r *Replica) Run(ctx context.Context) {
	if r.cfg.InputConfigMap != "" {
		go r.consumeInput(ctx, r.cfg.InputConfigMap)
	}
	ticker := time.NewTicker(r.cfg.Gossip / 2)
	defer ticker.Stop()
	for r.slot() < 0 && !r.learnSlot(ctx) {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
	for {
		go r.round(ctx)
		_, _ = r.refresh(ctx)
		r.checkBuild(ctx)
		r.findChain(ctx)
		r.attestCA(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// checkBuild holds this replica's own attestation to each accepted build
// not judged yet. A check that gets no answer is retried and evicts nothing.
// SelfCheck asks the attestation API, which may take its whole request
// timeout, far longer than T: it runs without r.mu (Replica.mu), so reads and
// gossip answers never wait for it.
func (r *Replica) checkBuild(ctx context.Context) {
	for _, m := range r.unjudged() {
		ok, err := r.cfg.SelfCheck(ctx, m)
		if err != nil {
			slog.Warn("Trust Authority replica cannot check its own build yet", "error", err)
			continue
		}
		r.judge(m, ok)
	}
}

// unjudged is the measurements of every accepted build this replica has
// not held its own attestation to yet.
func (r *Replica) unjudged() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == nil {
		return nil
	}
	var todo []string
	for _, b := range r.state.Accepted {
		if _, judged := r.own[b.Measurements]; !judged {
			todo = append(todo, b.Measurements)
		}
	}
	return todo
}

// judge records whether this replica's own attestation passes measurements.
func (r *Replica) judge(measurements string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.own[measurements] = ok
}

// Pending is what a replica that holds no chain publishes: its member key,
// the CA key a genesis would name, and optional TEE evidence for genesis.
type Pending struct {
	Cluster   string   `json:"cluster"`
	Endpoints []string `json:"endpoints"`
	CAKey     string   `json:"ca_key"`
	Member    string   `json:"member"`
	Evidence  []byte   `json:"evidence,omitempty"`
}

// findChain records whether the store of a replica that holds no chain
// already holds one: it then waits for a giver and is no genesis.
func (r *Replica) findChain(ctx context.Context) {
	r.mu.Lock()
	st, pending := r.store, r.state == nil
	r.mu.Unlock()
	if !pending || st == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.StoreTimeout)
	defer cancel()
	head, err := st.GetHead(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil && head != nil && r.state == nil {
		r.joining = true
	}
}

// Pending is nil once the replica holds a chain, or (genesis) found one in
// the store.
func (r *Replica) Pending(genesis bool) (*Pending, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state != nil || (genesis && r.joining) {
		return nil, nil
	}
	ca, err := cdschain.PublicKeyPEM(r.cfg.Mesh.Current().CA.Key.Public())
	return &Pending{
		Cluster:   r.cfg.Cluster,
		Endpoints: r.cfg.Endpoints,
		CAKey:     ca,
		Member:    r.memberPEM,
	}, err
}

// PendingGenesis returns the pending genesis descriptor, including TEE
// evidence binding this replica's slot, member key, and (when withCA is true)
// its mesh CA key when Attest is configured.
func (r *Replica) PendingGenesis(ctx context.Context, withCA bool) (*Pending, error) {
	p, err := r.Pending(true)
	if err != nil || p == nil || r.cfg.Attest == nil {
		return p, err
	}
	slot := r.slot()
	if slot < 0 {
		return nil, fmt.Errorf("%w: this replica has not learnt its slot yet", ErrUnavailable)
	}
	var caPub crypto.PublicKey
	if withCA {
		caPub = r.cfg.Mesh.Current().CA.Key.Public()
	}
	reportData, err := cdschain.GenesisMemberReportData(r.cfg.Cluster, slot, &r.member.PublicKey, caPub)
	if err != nil {
		return nil, err
	}
	evidence, err := r.cfg.Attest(ctx, reportData)
	if err != nil {
		return nil, err
	}
	p.Evidence = evidence
	return p, nil
}

// Handoff is what a giver hands a joiner: the chain, its head, the CA, the
// branches a resolve dropped, the store credential, the giver's member
// signature over the handoff, and fresh TEE evidence from the giver.
type Handoff struct {
	Entries       []cdschain.Entry         `json:"entries"`
	Head          *cdschain.Head           `json:"head,omitempty"`
	CACert        []byte                   `json:"ca_cert"`
	CAKey         []byte                   `json:"ca_key"`
	Dropped       map[cdschain.Hash]uint64 `json:"dropped,omitempty"`
	Credential    []byte                   `json:"credential,omitempty"`
	Sig           string                   `json:"sig,omitempty"`
	GiverSlot     uint32                   `json:"giver_slot,omitempty"`
	GiverEvidence []byte                   `json:"giver_evidence,omitempty"`
}

// handoff gives the keys to the pending replica at slot. Its attested
// build must be accepted at the head the member entry follows and again at
// the head the keys leave at: a new client, so a new handshake, under the
// pins of that head. The giver's own build is not checked.
func (r *Replica) handoff(ctx context.Context, slot int) {
	r.mu.Lock()
	busy := r.handing[slot]
	state := r.state
	r.handing[slot] = true
	r.mu.Unlock()
	if busy {
		return
	}
	if err := r.give(ctx, slot, state); err != nil {
		slog.Warn("Trust Authority key handoff did not complete", "slot", slot, "error", err)
	}
	r.mu.Lock()
	delete(r.handing, slot)
	r.mu.Unlock()
}

// errMemberWritten: the joiner is already the member of its slot.
var errMemberWritten = errors.New("the joiner is already the member")

// memberCompletedLocked reports whether key is the current member of slot and
// was either listed in genesis for that slot or has a majority-confirmed
// member entry.
func (r *Replica) memberCompletedLocked(slot int, key string) bool {
	if r.state == nil || slot < 0 || slot >= len(r.state.Members) || r.state.Members[slot] != key {
		return false
	}
	seq := r.state.MemberSeq[slot]
	if seq == 0 {
		return true
	}
	return len(r.done) > 0 && r.done[len(r.done)-1].Seq >= seq
}

func (r *Replica) give(ctx context.Context, slot int, state *cdschain.State) error {
	var p Pending
	if err := r.attestedCall(ctx, state, http.MethodGet, r.url(slot, JoinPath), nil, &p); err != nil {
		return err
	}
	if p.Cluster != r.cfg.Cluster {
		return fmt.Errorf("the joiner is of cluster %q", p.Cluster)
	}
	r.mu.Lock()
	completed := r.memberCompletedLocked(slot, p.Member)
	r.mu.Unlock()
	if !completed {
		if err := r.writeMember(ctx, slot, p.Member, state.Accepted); err != nil {
			return err
		}
	}
	// The keys leave at the store's head, which may hold an entry gossip
	// has not brought yet.
	raw, readSeq, err := r.refreshRead(ctx)
	if err != nil {
		return err
	}
	var read cdschain.Head
	if raw != nil {
		if err := cdschain.DecodeStrict(raw, &read); err != nil {
			return err
		}
	}
	r.mu.Lock()
	h := Handoff{Entries: slices.Clone(r.chain), Dropped: maps.Clone(r.dropped), Credential: r.credential}
	state, halted := r.state, r.fork != nil
	ahead := r.memberAheadSeqLocked(readSeq)
	completed = r.memberCompletedLocked(slot, p.Member)
	r.mu.Unlock()
	if ahead > 0 || read != state.Head {
		// The store may withhold from this replica: the joiner would be
		// judged by builds the set may no longer accept.
		return fmt.Errorf("the keys do not leave at head %d: the store held %d when read and a member gossiped %d", state.Head.Seq, readSeq, ahead)
	}
	// A halted replica hands nothing over, and the joiner must be either
	// listed in genesis for its slot or have a completed member entry.
	if halted || !completed {
		return errors.New("the joiner is not a confirmed member at the head the keys would leave at")
	}
	certPEM, keyPEM, err := r.cfg.Mesh.Current().CA.PEM()
	if err != nil {
		return err
	}
	// The key is sealed to the member key the joiner showed on the attested
	// join call: only that instance can open it, whichever instance the
	// host routes this connection to.
	h.CACert = certPEM
	sealed, err := sealToMember(p.Member, r.cfg.Cluster, keyPEM)
	clear(keyPEM)
	if err != nil {
		return err
	}
	head := state.Head
	sig, err := signHandoff(r.member, r.cfg.Cluster, head, sealed)
	if err != nil {
		return err
	}
	giverSlot := r.slot()
	if giverSlot < 0 {
		return errors.New("giver has not learnt its slot yet")
	}
	h.Head = &head
	h.CAKey = sealed
	h.Sig = sig
	h.GiverSlot = uint32(giverSlot)
	if len(state.GenesisEvidence) > 0 && r.cfg.Attest == nil {
		return errors.New("genesis carries evidence but giver has no attester configured")
	}
	if r.cfg.Attest != nil {
		rd, err := cdschain.HandoffGiverReportData(r.cfg.Cluster, h.GiverSlot, &r.member.PublicKey, []byte(sig))
		if err != nil {
			return err
		}
		ev, err := r.cfg.Attest(ctx, rd[:sha512.Size384])
		if err != nil {
			return fmt.Errorf("attest handoff giver: %w", err)
		}
		h.GiverEvidence = ev
	}
	if err := r.attestedCall(ctx, state, http.MethodPost, r.url(slot, HandoffPath), h, nil); err != nil {
		return err
	}
	slog.Info("Trust Authority handed the keys to a joiner", "audit", true, "slot", slot, "head", state.Head.Seq)
	return nil
}

// writeMember makes key the member of slot. The entry is signed at the head
// the write reads, so other writers moving the head while the attested join
// ran do not make it lose; but only while the accepted builds are the ones
// the join was attested under.
func (r *Replica) writeMember(ctx context.Context, slot int, key string, attested []cdschain.Build) error {
	member := func(at *cdschain.State) (cdschain.Entry, error) {
		switch {
		case at.Members[slot] == key:
			seq := at.MemberSeq[slot]
			if seq == 0 {
				return cdschain.Entry{}, errMemberWritten
			}
			r.mu.Lock()
			var existing cdschain.Entry
			ok := seq < uint64(len(r.chain))
			if ok {
				existing = r.chain[seq]
			}
			r.mu.Unlock()
			if ok {
				return existing, nil
			}
			return cdschain.Entry{}, errMemberWritten
		case !slices.Equal(at.Accepted, attested):
			return cdschain.Entry{}, fmt.Errorf("%w: the accepted builds changed after the join was attested", ErrConflict)
		}
		payload, _ := json.Marshal(cdschain.Member{Slot: slot, Key: key})
		return cdschain.Sign(r.member, cdschain.Body{Cluster: r.cfg.Cluster, Seq: at.Head.Seq + 1, Prev: at.Head.Hash, Type: cdschain.TypeMember, Payload: payload})
	}
	_, confirmed, err := r.commit(ctx, member, false)
	if errors.Is(err, errMemberWritten) || (err == nil && confirmed) {
		return nil
	}
	if err == nil {
		err = errors.New("a majority did not confirm it")
	}
	return fmt.Errorf("member entry for slot %d not done: %w", slot, err)
}

// attestedCall calls a replica over a fresh client pinned to state's builds.
func (r *Replica) attestedCall(ctx context.Context, state *cdschain.State, method, url string, in, out any) error {
	client, err := r.cfg.Attested(armtls.Pins(state.Pins().Policy()))
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	return Call(ctx, client, method, url, in, out)
}

// Start makes a pending replica a member: a genesis (no CA key: its own CA
// must be the one entry 0 names) or a handoff. The chain must start at a
// genesis signed by a launch operator key, for this cluster and endpoints,
// and name this replica's member key at its slot.
func (r *Replica) Start(h Handoff) error {
	return r.StartContext(context.Background(), h)
}

// StartContext is Start with a context for verifying genesis evidence.
func (r *Replica) StartContext(ctx context.Context, h Handoff) error {
	if r.slot() < 0 {
		return fmt.Errorf("%w: this replica has not learnt its slot yet", ErrUnavailable)
	}
	state, err := cdschain.Verify(h.Entries)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	switch {
	case h.Entries[0].VerifySignature(r.cfg.OperatorKeys) != nil:
		return fmt.Errorf("%w: the genesis is not signed by a launch operator key", ErrInvalid)
	case state.Cluster != r.cfg.Cluster || !slices.Equal(state.Endpoints, r.cfg.Endpoints):
		return fmt.Errorf("%w: the chain is of another cluster or endpoint list", ErrInvalid)
	case state.Members[r.slot()] != r.memberPEM:
		return fmt.Errorf("%w: the chain does not name this replica the member of slot %d", ErrInvalid, r.slot())
	case h.CAKey == nil && !state.CAKey.Equal(r.cfg.Mesh.Current().CA.Key.Public()):
		return fmt.Errorf("%w: the genesis names another CA key", ErrInvalid)
	}
	r.mu.Lock()
	notPending := r.state != nil || (h.CAKey == nil && r.joining)
	r.mu.Unlock()
	if notPending {
		return ErrNotPending
	}
	// Verify genesis TEE evidence only at genesis start (h.CAKey == nil).
	// Joiners receiving a handoff rely on the giver's member signature and do
	// not re-verify aged genesis collateral.
	if h.CAKey == nil && len(state.GenesisEvidence) > 0 {
		genesisState := state
		if len(h.Entries) > 1 {
			if genesisState, err = cdschain.VerifyGenesis(h.Entries[0]); err != nil {
				return fmt.Errorf("%w: %w", ErrInvalid, err)
			}
		}
		if err := r.verifyGenesisEvidence(ctx, genesisState); err != nil {
			return err
		}
	}
	if h.CAKey != nil {
		if h.Head == nil || *h.Head != state.Head {
			return fmt.Errorf("%w: handoff head does not match chain head %d (%s)", ErrInvalid, state.Head.Seq, state.Head.Hash)
		}
		if len(state.GenesisEvidence) > 0 {
			if err := r.verifyHandoffGiver(ctx, state, h); err != nil {
				return err
			}
		} else if err := verifyHandoffSig(r.cfg.Cluster, state, h.CAKey, h.Sig); err != nil {
			return fmt.Errorf("%w: handoff signature: %w", ErrInvalid, err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// A replica whose store holds a chain is no genesis, but takes a handoff.
	if r.state != nil || (h.CAKey == nil && r.joining) {
		return ErrNotPending
	}
	if h.CAKey != nil {
		if err := r.adoptCA(h.CACert, h.CAKey, state.CAKey); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	r.chain, r.state = h.Entries, state
	for k, v := range h.Dropped {
		r.dropped[k] = v
	}
	if h.Credential != nil && r.store == nil {
		if err := r.setCredentialLocked(h.Credential); err != nil {
			slog.Warn("Trust Authority replica refused the handed store credential", "error", err)
		}
	}
	r.adoptedLocked()
	slog.Info("Trust Authority replica holds the chain", "audit", true, "head", state.Head.Seq, "genesis", state.Genesis)
	return nil
}

// verifyGenesisEvidence verifies every member evidence item in genesis against
// the genesis accepted builds, requiring every slot to be covered and exactly
// one slot to bind the genesis CA key.
func (r *Replica) verifyGenesisEvidence(ctx context.Context, genesis *cdschain.State) error {
	if r.cfg.VerifyEvidence == nil {
		return fmt.Errorf("%w: genesis carries evidence but no evidence verifier is configured", ErrInvalid)
	}
	pins := armtls.Pins(genesis.Pins().Policy())
	caSlots := 0
	for _, item := range genesis.GenesisEvidence {
		memberPub, err := cdschain.ParseKey(genesis.Members[item.Slot])
		if err != nil {
			return fmt.Errorf("%w: genesis member %d: %w", ErrInvalid, item.Slot, err)
		}
		rdWithCA, err := cdschain.GenesisMemberReportData(genesis.Cluster, item.Slot, memberPub, genesis.CAKey)
		if err != nil {
			return fmt.Errorf("%w: genesis evidence slot %d: %w", ErrInvalid, item.Slot, err)
		}
		rdNoCA, err := cdschain.GenesisMemberReportData(genesis.Cluster, item.Slot, memberPub, nil)
		if err != nil {
			return fmt.Errorf("%w: genesis evidence slot %d: %w", ErrInvalid, item.Slot, err)
		}
		tryCAFirst := item.Slot == r.slot()
		first, second := rdNoCA, rdWithCA
		if tryCAFirst {
			first, second = rdWithCA, rdNoCA
		}
		if err := r.cfg.VerifyEvidence(ctx, pins, item.Evidence, first); err == nil {
			if tryCAFirst {
				caSlots++
			}
			continue
		}
		err = r.cfg.VerifyEvidence(ctx, pins, item.Evidence, second)
		if err != nil {
			return fmt.Errorf("%w: genesis evidence for slot %d failed verification: %w", ErrInvalid, item.Slot, err)
		}
		if !tryCAFirst {
			caSlots++
		}
	}
	if caSlots != 1 {
		return fmt.Errorf("%w: genesis evidence must bind the CA key on exactly one slot, got %d", ErrInvalid, caSlots)
	}
	return nil
}

// handoffSigDomain separates handoff signatures from chain and gossip signatures.
const handoffSigDomain = "c8s-cds-handoff-sig-v1\x00"

// handoffSigData is the signed payload for a key handoff:
// "c8s-cds-handoff-sig-v1\0" || u8(len(cluster)) || cluster ||
// u64be(seq) || hash || SHA-256(sealed_key).
func handoffSigData(cluster string, head cdschain.Head, sealedKey []byte) ([]byte, error) {
	if len(cluster) > 255 {
		return nil, fmt.Errorf("cluster %q exceeds 255 bytes", cluster)
	}
	keyHash := sha256.Sum256(sealedKey)
	buf := make([]byte, 0, len(handoffSigDomain)+1+len(cluster)+8+len(head.Hash)+len(keyHash))
	buf = append(buf, handoffSigDomain...)
	buf = append(buf, byte(len(cluster)))
	buf = append(buf, cluster...)
	buf = binary.BigEndian.AppendUint64(buf, head.Seq)
	buf = append(buf, head.Hash[:]...)
	buf = append(buf, keyHash[:]...)
	return buf, nil
}

func signHandoff(key *ecdsa.PrivateKey, cluster string, head cdschain.Head, sealedKey []byte) (string, error) {
	msg, err := handoffSigData(cluster, head, sealedKey)
	if err != nil {
		return "", err
	}
	return operatorauth.SignDetached(key, msg)
}

func verifyHandoffSig(cluster string, state *cdschain.State, sealedKey []byte, sig string) error {
	msg, err := handoffSigData(cluster, state.Head, sealedKey)
	if err != nil {
		return err
	}
	members := make([]*ecdsa.PublicKey, 0, len(state.Members))
	for _, pemKey := range state.Members {
		pub, err := cdschain.ParseKey(pemKey)
		if err != nil {
			return err
		}
		members = append(members, pub)
	}
	return operatorauth.VerifyDetached(members, msg, sig)
}

// verifyHandoffGiver verifies that h was signed by the member key at
// h.GiverSlot and carries fresh TEE evidence binding that giver's slot, member
// key, and handoff signature against state.Accepted (without re-verifying aged
// genesis evidence).
func (r *Replica) verifyHandoffGiver(ctx context.Context, state *cdschain.State, h Handoff) error {
	if len(h.GiverEvidence) == 0 {
		return fmt.Errorf("%w: handoff carries no giver evidence", ErrInvalid)
	}
	if r.cfg.VerifyEvidence == nil {
		return fmt.Errorf("%w: handoff requires giver evidence verification but no verifier is configured", ErrInvalid)
	}
	if uint64(h.GiverSlot) >= uint64(len(state.Members)) {
		return fmt.Errorf("%w: handoff giver slot %d outside the %d members", ErrInvalid, h.GiverSlot, len(state.Members))
	}
	giverKey, err := cdschain.ParseKey(state.Members[int(h.GiverSlot)])
	if err != nil {
		return fmt.Errorf("%w: handoff giver member %d: %w", ErrInvalid, h.GiverSlot, err)
	}
	msg, err := handoffSigData(r.cfg.Cluster, state.Head, h.CAKey)
	if err != nil {
		return fmt.Errorf("%w: handoff signature: %w", ErrInvalid, err)
	}
	if err := operatorauth.VerifyDetached([]*ecdsa.PublicKey{giverKey}, msg, h.Sig); err != nil {
		return fmt.Errorf("%w: handoff signature from slot %d: %w", ErrInvalid, h.GiverSlot, err)
	}
	rd, err := cdschain.HandoffGiverReportData(state.Cluster, h.GiverSlot, giverKey, []byte(h.Sig))
	if err != nil {
		return fmt.Errorf("%w: handoff giver report data: %w", ErrInvalid, err)
	}
	pins := armtls.Pins(state.Pins().Policy())
	if err := r.cfg.VerifyEvidence(ctx, pins, h.GiverEvidence, rd[:sha512.Size384]); err != nil {
		return fmt.Errorf("%w: handoff giver evidence failed verification: %w", ErrInvalid, err)
	}
	return nil
}

// handoffSealLabel binds a sealed CA key to the handoff of one cluster (the
// HPKE info string).
const handoffSealLabel = "c8s-cds-handoff/v1/"

// sealToMember encrypts plain to a member key (HPKE, DHKEM P-256).
func sealToMember(memberPEM, cluster string, plain []byte) ([]byte, error) {
	pub, err := cdschain.ParseKey(memberPEM)
	if err != nil {
		return nil, err
	}
	ecdhPub, err := pub.ECDH()
	if err != nil {
		return nil, err
	}
	pk, err := hpke.NewDHKEMPublicKey(ecdhPub)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(handoffSealLabel+cluster), plain)
}

// adoptCA opens the CA key sealed to this replica's member key and adopts it.
func (r *Replica) adoptCA(certPEM, sealed []byte, want *ecdsa.PublicKey) error {
	priv, err := r.member.ECDH()
	if err != nil {
		return err
	}
	k, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return err
	}
	keyPEM, err := hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(handoffSealLabel+r.cfg.Cluster), sealed)
	if err != nil {
		return fmt.Errorf("the CA key is not sealed to this replica's member key: %w", err)
	}
	defer clear(keyPEM)
	return r.cfg.Mesh.Adopt(certPEM, keyPEM, want)
}

// ErrNotPending is a genesis or handoff to a replica that holds a chain.
var ErrNotPending = errors.New("the replica already holds a chain")

// SetCredential installs the Kubernetes store credential.
func (r *Replica) SetCredential(data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.setCredentialLocked(data)
}

func (r *Replica) setCredentialLocked(data []byte) error {
	store, err := OpenKube(data, r.cfg.Cluster)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	r.store, r.credential = store, bytes.Clone(data)
	return nil
}

func (r *Replica) url(slot int, path string) string {
	return "https://" + r.cfg.Endpoints[slot] + path
}

// Call sends in as JSON and decodes a 2xx answer, capped, into out.
func Call(ctx context.Context, client *http.Client, method, url string, in, out any) error {
	return call(ctx, client, method, url, in, out, maxAnswer)
}

func call(ctx context.Context, client *http.Client, method, url string, in, out any, limit int64) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := readutil.ReadAll(resp.Body, limit)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &operatorauth.StatusError{Status: resp.StatusCode, Body: string(bytes.TrimSpace(data))}
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

// maxAnswer caps any HA answer: a handoff carries the whole chain.
const maxAnswer = 1 << 30
