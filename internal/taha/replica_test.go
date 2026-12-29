package taha

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// Genesis on one replica; the others join by handoff and every
// replica serves the done write.
func TestGenesisJoinAndWrite(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	head := s.write(0)
	for slot := range 3 {
		s.waitFor("every replica to serve the write", func() bool { h, err := s.serves(slot); return err == nil && h == head })
	}
}

// Entry 0 is written create-if-absent once the store answers.
func TestGenesisBeforeStore(t *testing.T) {
	s := newSet(t, 1)
	s.node(0).setStore(nil)
	s.start()
	_, err := s.serves(0)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("served without a store: %v", err)
	}
	s.node(0).setStore(s.store)
	s.waitServing(0)
	if s.storeHead().Seq != 0 {
		t.Fatalf("store head %+v", s.storeHead())
	}
}

// Two writers race for one seq: the entry whose compare-and-swap lost is
// refused with 409 and never held, served or gossiped.
func TestCASLoserNeverHeld(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	won, lost := s.entry(s.node(1).State().Head, 1), s.entry(s.node(1).State().Head, 2)
	s.node(1).setStore(losingStore{s.store, func() {
		if _, _, err := s.node(0).commit(context.Background(), fixed(won), false); err != nil {
			t.Errorf("the winning write: %v", err)
		}
	}})
	if _, _, err := s.node(1).commit(context.Background(), fixed(lost), false); !errors.Is(err, ErrConflict) {
		t.Fatalf("losing write: %v", err)
	}
	if s.node(1).State().Head.Hash == lost.Hash() {
		t.Fatal("the replica holds the entry whose swap lost")
	}
}

// losingStore lets another write win the race for its first swap.
type losingStore struct {
	Store
	win func()
}

func (l losingStore) CASHead(ctx context.Context, old, next []byte) error {
	if l.win != nil {
		l.win()
	}
	return l.Store.CASHead(ctx, old, next)
}

// A write no majority holds after its round is not done.
func TestWriteWithoutAMajorityIsNotDone(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	s.fault(1, true, 0)
	s.fault(2, true, 0)
	if _, done, err := s.node(0).commit(context.Background(), fixed(s.entry(s.node(0).State().Head, 1)), false); err != nil || done {
		t.Fatalf("done=%v %v with no peer answering", done, err)
	}
}

// A store rolled back is written forward; no replica
// serves below what it holds, and nobody refuses for it.
func TestStoreRollbackWrittenForward(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	old, _ := s.store.GetHead(context.Background())
	head := s.write(0)
	s.write(1)
	s.setHead(old)
	for slot := range 3 {
		if h, err := s.serves(slot); err != nil || h.Seq < head.Seq {
			t.Fatalf("slot %d served %+v %v after a rollback", slot, h, err)
		}
	}
	if s.storeHead().Seq < head.Seq+1 {
		t.Fatalf("store not written forward: %+v", s.storeHead())
	}
}

// A wiped store is re-seeded from a replica's memory.
func TestStoreWipedReseeded(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	head := s.write(0)
	fresh := NewMemory()
	for _, n := range s.nodes {
		n.setStore(fresh)
	}
	s.store = fresh
	if h, err := s.serves(1); err != nil || h != head {
		t.Fatalf("after a wipe: %+v %v", h, err)
	}
	if s.storeHead() != head {
		t.Fatalf("store not re-seeded: %+v", s.storeHead())
	}
}

// A store head on another branch, below the held head, halts.
func TestStoreOtherBranchHalts(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	genesis := s.node(0).State().Head
	s.write(0)
	s.write(0)
	other := s.entry(genesis, 3)
	data, _ := other.Encode()
	_ = s.store.PutEntry(context.Background(), other.Hash(), data)
	raw, _ := json.Marshal(cdschain.Head{V: 1, Cluster: "lane", Seq: 1, Hash: other.Hash()})
	s.setHead(raw)
	if _, err := s.serves(0); !errors.Is(err, ErrHalted) && s.node(0).halted() == nil {
		t.Fatalf("not halted on another branch: %v", err)
	}
}

// REROOT: a store holding another genesis is a fork at seq 0.
func TestForeignGenesisRefused(t *testing.T) {
	a, b := newSet(t, 1), newSet(t, 1)
	a.bootstrap()
	b.start()
	b.node(0).setStore(a.store)
	b.waitFor("the foreign chain to halt the replica", func() bool { _, _ = b.serves(0); return b.node(0).halted() != nil })
	if f := b.node(0).halted(); f.Seq != 0 {
		t.Fatalf("fork %+v", f)
	}
}

// A store head naming any seq costs a bounded walk, even over a long
// run of linked entries that do not verify.
func TestHugeStoreHeadDoesNotAllocate(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	prev := s.node(0).State().Head.Hash
	for seq := uint64(1); seq <= maxWalk+10; seq++ {
		body, _ := json.Marshal(cdschain.Body{V: 1, Cluster: "lane", Seq: seq, Prev: prev, Type: cdschain.TypeOperatorKeys, Payload: json.RawMessage(`{"keys":""}`)})
		e := cdschain.Entry{Body: body, Sig: "x"}
		data, _ := e.Encode()
		_ = s.store.PutEntry(context.Background(), e.Hash(), data)
		prev = e.Hash()
	}
	raw, _ := json.Marshal(cdschain.Head{V: 1, Cluster: "lane", Seq: maxWalk + 10, Hash: prev})
	s.setHead(raw)
	// Only the read below walks the store: no gossip tick reads it too.
	s.node(0).cancel()
	time.Sleep(T)
	counting := &countingStore{Store: s.store}
	s.node(0).setStore(counting)
	if _, err := s.serves(0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("served a store head that does not verify: %v", err)
	}
	if entries, reads := counting.entries.Load(), counting.reads.Load(); reads != 1 || entries > maxWalk {
		t.Fatalf("%d store reads walked %d entries", reads, entries)
	}
}

// Freshness needs pongs within T to this replica's pings.
func TestLatePongsAreNotFresh(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	s.fault(1, false, 2*T)
	s.fault(2, false, 2*T)
	s.waitFor("slot 0 to refuse", func() bool { _, err := s.serves(0); return errors.Is(err, ErrUnavailable) })
	s.fault(1, false, 0)
	s.waitServing(0)
}

// A replica cut off from a majority refuses reads and writes.
func TestMinorityRefuses(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	s.fault(1, true, 0)
	s.fault(2, true, 0)
	s.waitFor("slot 0 to refuse", func() bool { _, err := s.serves(0); return err != nil })
	if _, _, err := s.node(0).Submit(context.Background(), s.entry(s.node(0).State().Head, 1)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a cut-off replica took a write: %v", err)
	}
}

// A replica on a withholding store learns a done write from its
// peers within about T and writes its store forward; it does not halt.
func TestWithheldReplicaCatchesUp(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	stale := s.store.Clone()
	s.node(2).setStore(stale)
	head := s.write(0)
	s.waitFor("slot 2 to serve the write", func() bool { h, err := s.serves(2); return err == nil && h == head })
	if s.node(2).halted() != nil {
		t.Fatal("a withheld replica halted")
	}
	raw, _ := stale.GetHead(context.Background())
	var h cdschain.Head
	if json.Unmarshal(raw, &h) != nil || h != head {
		t.Fatalf("withheld store not written forward: %s", raw)
	}
}

// Two writes at one seq, one per store of an equivocating host, are
// never both done, in either order; the replicas then halt.
func TestTwoWritesAtOneSeqNeverBothDone(t *testing.T) {
	for _, first := range []int{0, 2} {
		s := newSet(t, 3)
		s.bootstrap()
		s.node(2).setStore(s.store.Clone())
		base := s.node(0).State().Head
		// Until both writes are in, only the first writer reaches out: a
		// pong carrying the first write, or a store written forward with
		// it, would turn the second into a 409 rather than a write at the
		// same seq.
		for slot := range 3 {
			s.mute(slot, slot != first)
		}
		done := 0
		for _, slot := range []int{first, 2 - first} {
			e := s.entry(base, slot+1)
			if _, ok, err := s.node(slot).commit(context.Background(), fixed(e), false); err == nil && ok {
				done++
			}
			if h := s.node(slot).State().Head; h.Hash != e.Hash() {
				t.Fatalf("first=%d: slot %d holds head %+v, not its write", first, slot, h)
			}
		}
		for slot := range 3 {
			s.mute(slot, false)
		}
		if done > 1 {
			t.Fatalf("first=%d: both writes at seq %d answered done", first, base.Seq+1)
		}
		s.waitFor("a fork halt", func() bool { return s.node(1).halted() != nil || s.node(0).halted() != nil })
	}
}

// A new instance at a slot displaces the member, which goes idle.
func TestDisplacedMemberGoesIdle(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	old := s.node(1)
	s.boot(1, buildA)
	s.waitServing(1)
	s.node(0).mu.Lock()
	chain, state := slices.Clone(s.node(0).chain), s.node(0).state
	s.node(0).mu.Unlock()
	old.mu.Lock()
	old.chain, old.state = chain, state
	old.mu.Unlock()
	if _, err := old.Current(context.Background()); err == nil || !strings.Contains(err.Error(), "not the member") {
		t.Fatalf("a displaced member: %v", err)
	}
}

// A joiner whose build is not accepted gets no keys and no slot.
func TestUnacceptedJoinerStaysPending(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	s.boot(2, buildB)
	time.Sleep(5 * T)
	if s.node(2).State() != nil || s.node(0).State().Members[2] == s.node(2).memberPEM {
		t.Fatal("an unaccepted build joined")
	}
}

// The keys leave only to a joiner accepted at the store's head when
// they leave, even when the accepted set changes between the check and the
// keys: here the genesis already names the joiner, so no member entry orders
// the two, and the eviction reaches only the store, so the giver learns it
// only by reading the store.
func TestHandoffRechecksAtNewHead(t *testing.T) {
	s := newSet(t, 3, buildA, buildA, buildB)
	var once sync.Once
	s.mu.Lock()
	s.onAttested = func(req *http.Request) {
		if req.Method == http.MethodGet && req.URL.Host == "r2:8443" {
			once.Do(func() { s.storeWrite(s.accepted(s.storeHead(), buildA)) })
		}
	}
	s.mu.Unlock()
	// The hook reads the store's head: slot 2 is down until slot 0 has
	// written the genesis forward, so no join call to it comes first.
	s.fault(2, true, 0)
	s.start(buildA, buildB)
	s.waitFor("the genesis in the store", func() bool {
		raw, _ := s.store.GetHead(context.Background())
		var h cdschain.Head
		return json.Unmarshal(raw, &h) == nil && h.Hash == s.genesis.Hash()
	})
	s.fault(2, false, 0)
	time.Sleep(10 * T)
	if s.node(2).State() != nil {
		t.Fatal("a joiner evicted while it was admitted got the keys")
	}
}

// A halted replica hands nothing over, even to a replica the genesis
// already names.
func TestHaltedGiverRefuses(t *testing.T) {
	s := newSet(t, 3)
	s.start()
	s.node(0).mu.Lock()
	s.node(0).haltLocked(Fork{Seq: 0})
	s.node(0).mu.Unlock()
	time.Sleep(5 * T)
	if s.node(1).State() != nil || s.node(2).State() != nil {
		t.Fatal("a halted replica handed the keys over")
	}
}

// Raise-floor: a build no longer accepted stops serving; U1: it still
// hands the keys to a joiner of an accepted build.
func TestEvictedBuildStillHandsOff(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	s.write(0)
	if _, done, err := s.node(0).Submit(context.Background(), s.accepted(s.node(0).State().Head, buildC)); err != nil || !done {
		t.Fatalf("self-retirement was not confirmed: done=%v, err=%v", done, err)
	}
	s.waitFor("the evicted build to stop", func() bool { _, err := s.serves(1); return err != nil })
	s.boot(0, buildC)
	s.waitServing(0)
}

// A self check that gets no answer evicts nothing.
func TestUnansweringSelfCheckEvictsNothing(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	s.mu.Lock()
	s.nodes[0].selfErr = true
	s.mu.Unlock()
	if _, _, err := s.node(0).Submit(context.Background(), s.accepted(s.node(0).State().Head, buildA, buildB)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * T)
	s.waitServing(0)
}

// Resolve: the replica holding the dropped entry drops it and catches up;
// reads racing the cut do not panic.
func TestResolveSettlesFork(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	s.node(2).setStore(s.store.Clone())
	base := s.node(0).State().Head
	keep, drop := s.entry(base, 1), s.entry(base, 2)
	// As in TestACutReplicaServesOnlyOnceItHoldsTheKeptEntry: slot 2 takes
	// the dropped entry, unreachable, before the kept one exists.
	s.fault(2, true, 0)
	_, _, _ = s.node(2).commit(context.Background(), fixed(drop), false)
	if h := s.node(2).State().Head; h.Hash != drop.Hash() {
		t.Fatalf("slot 2 holds head %+v, not the dropped entry", h)
	}
	_, _, _ = s.node(0).commit(context.Background(), fixed(keep), false)
	s.waitFor("the dropped side to halt", func() bool { return s.node(2).halted() != nil })
	s.fault(2, false, 0)
	s.node(2).setStore(s.store)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 50 {
			_, _ = s.node(2).Current(context.Background())
		}
	})
	for slot := range 3 {
		if err := s.node(slot).Resolve(base.Seq+1, keep.Hash(), drop.Hash()); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	for slot := range 3 {
		s.waitFor("every replica on the kept entry", func() bool {
			h, err := s.serves(slot)
			return err == nil && h.Seq == base.Seq+1 && h.Hash == keep.Hash()
		})
	}
}

// A replica that a resolve cut back serves nothing until it holds the kept
// entry: that entry may be a done write, and its store may still show the
// dropped branch, which it then writes over with the shorter chain.
func TestACutReplicaServesOnlyOnceItHoldsTheKeptEntry(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	s.node(2).setStore(s.store.Clone())
	base := s.node(0).State().Head
	keep, drop := s.entry(base, 1), s.entry(base, 2)
	// Slot 2 takes the dropped entry before the kept one exists: a pong
	// carrying the kept entry first would leave it nothing to drop. No peer
	// reaches it, so none hears of the dropped entry before the kept one is done.
	s.fault(2, true, 0)
	_, _, _ = s.node(2).commit(context.Background(), fixed(drop), false)
	if h := s.node(2).State().Head; h.Hash != drop.Hash() {
		t.Fatalf("slot 2 holds head %+v, not the dropped entry", h)
	}
	if _, done, err := s.node(0).commit(context.Background(), fixed(keep), false); err != nil || !done {
		t.Fatalf("the kept entry is not done: %v %v", done, err)
	}
	s.waitFor("the dropped side to halt", func() bool { return s.node(2).halted() != nil })
	s.fault(2, false, 0)
	if err := s.node(2).Resolve(base.Seq+1, keep.Hash(), drop.Hash()); err != nil {
		t.Fatal(err)
	}
	if state, err := s.node(2).Current(context.Background()); err == nil && state.Head.Seq <= base.Seq {
		t.Fatalf("served head %d below the done entry at %d", state.Head.Seq, base.Seq+1)
	}
	s.waitFor("the cut replica to serve the kept entry", func() bool {
		h, err := s.serves(2)
		return err == nil && h.Hash == keep.Hash()
	})
}

// An own-build check that hangs, as one waiting on a slow attestation API,
// holds no lock: the replica serves while it runs.
func TestSlowSelfCheckBlocksNoRead(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	n := s.node(0)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	s.mu.Lock()
	n.selfWait, n.selfEntered = release, entered
	s.mu.Unlock()
	if _, _, err := n.Submit(context.Background(), s.accepted(n.State().Head, buildA, buildB)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the newly accepted build was never checked")
	}
	served := make(chan error, 1)
	go func() {
		_, err := s.serves(0)
		served <- err
	}()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("refused while its own build check ran: %v", err)
		}
	case <-time.After(5 * T):
		t.Fatal("a read waited for the own-build check")
	}
}

// A store rolled back to an older head of the chain is written forward,
// and the replica never serves below the head it holds.
func TestStoreRollbackIsWrittenForward(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	old, _ := s.store.GetHead(context.Background())
	s.write(0)
	head := s.write(0)
	s.setHead(old)
	if got, err := s.serves(0); err != nil || got != head {
		t.Fatalf("served %+v %v after the store rolled back, want %+v", got, err, head)
	}
	if got := s.storeHead(); got.Seq != head.Seq || got.Hash != head.Hash {
		t.Fatalf("store head %+v, not written forward to %+v", got, head)
	}
}

// A replica refuses a resolution dropping an entry it answered done.
func TestResolveRefusesDoneEntry(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	head := s.write(0)
	s.node(0).mu.Lock()
	s.node(0).haltLocked(Fork{Seq: head.Seq, Mine: head.Hash, Theirs: cdschain.Hash{7}})
	s.node(0).mu.Unlock()
	if err := s.node(0).Resolve(head.Seq, cdschain.Hash{7}, head.Hash); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "done") {
		t.Fatalf("dropped a done entry: %v", err)
	}
}

// A resolution past the held chain naming the zero hash as dropped is taken
// as by any replica behind the seq: nothing is cut.
func TestResolvePastTheChainCutsNothing(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	head := s.node(0).State().Head
	if err := s.node(0).Resolve(head.Seq+5, cdschain.Hash{7}, cdschain.Hash{}); err != nil {
		t.Fatal(err)
	}
	if got := s.node(0).State().Head; got != head {
		t.Fatalf("head %+v after a resolution past the chain, want %+v", got, head)
	}
}

// After a resolve at S, a store walk and a pong start where the reader's
// chain ends, not at S: else once the chain grows past the walk and pong
// bounds above S, a replica behind never catches up.
func TestAfterAResolveReadsStartAtTheHead(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	n := s.node(0)
	resolved := n.State().Head.Seq + 1
	if err := n.Resolve(resolved, cdschain.Hash{7}, cdschain.Hash{8}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		s.write(0)
	}
	n.cancel()
	time.Sleep(T)
	head := n.State().Head
	ping, err := n.sign(Note{Cluster: "lane", Slot: 0, Nonce: "n", Head: head, From: resolved})
	if err != nil {
		t.Fatal(err)
	}
	if pong, err := n.HandleGossip(context.Background(), ping); err != nil || len(pong.Entries) != 0 {
		t.Fatalf("a pong to a pinger at this head carried %d entries: %v", len(pong.Entries), err)
	}
	e := s.entry(head, 1)
	data, _ := e.Encode()
	old, _ := s.store.GetHead(context.Background())
	next, _ := json.Marshal(cdschain.Head{V: 1, Cluster: "lane", Seq: head.Seq + 1, Hash: e.Hash()})
	_ = s.store.PutEntry(context.Background(), e.Hash(), data)
	if err := s.store.CASHead(context.Background(), old, next); err != nil {
		t.Fatal(err)
	}
	counting := &countingStore{Store: s.store}
	n.setStore(counting)
	if got, err := s.serves(0); err != nil || got.Hash != e.Hash() || counting.entries.Load() != 1 {
		t.Fatalf("served %+v %v after reading %d store entries, want the new head after 1", got, err, counting.entries.Load())
	}
}

// A ping not signed by a member costs no store read.
func TestUnsignedPingCausesNoWork(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	k := newKey(t)
	note, _ := json.Marshal(Note{Cluster: "lane", Slot: 0, Head: cdschain.Head{Seq: 99}})
	e, _ := cdschain.Sign(k, cdschain.Body{Cluster: "lane", Type: "gossip", Payload: note})
	counting := &countingStore{Store: s.store}
	s.node(0).setStore(counting)
	if _, err := s.node(0).HandleGossip(context.Background(), Gossip{Note: e}); !errors.Is(err, ErrInvalid) || counting.reads.Load() > 0 {
		t.Fatalf("unsigned ping: %v, %d store reads", err, counting.reads.Load())
	}
}

type countingStore struct {
	Store
	reads, entries atomic.Int64
}

func (c *countingStore) GetEntry(ctx context.Context, h cdschain.Hash) ([]byte, error) {
	c.entries.Add(1)
	return c.Store.GetEntry(ctx, h)
}

func (c *countingStore) GetHead(ctx context.Context) ([]byte, error) {
	c.reads.Add(1)
	return c.Store.GetHead(ctx)
}

// The chain's size warning fires as it grows.
func TestChainSizeWarns(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	for range 3 {
		s.write(0)
	}
	if s.node(0).warned[0] == 0 {
		t.Fatal("no size warning past the threshold")
	}
}

// Operator requests are checked under the held chain's operator keys,
// not the launch file's.
func TestOperatorRequestsUseTheChainsKeys(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	rotated := newKey(t)
	pem, _ := cdschain.PublicKeyPEM(&rotated.PublicKey)
	payload, _ := json.Marshal(cdschain.OperatorKeys{Keys: pem})
	head := s.node(0).State().Head
	if _, _, err := s.node(0).Submit(context.Background(), s.sign(cdschain.Body{Cluster: "lane", Seq: head.Seq + 1, Prev: head.Hash, Type: cdschain.TypeOperatorKeys, Payload: payload})); err != nil {
		t.Fatal(err)
	}
	var got []*ecdsa.PublicKey
	h := s.node(0).Handler(func(_ *http.Request, _ []byte, keys []*ecdsa.PublicKey) error { got = keys; return errors.New("no") })
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, ResolvePath, strings.NewReader("{}")))
	if len(got) != 1 || !got[0].Equal(&rotated.PublicKey) {
		t.Fatalf("the request was checked under %d keys, not the rotated one", len(got))
	}
	if keys := s.node(0).OperatorKeys(); len(keys) != 1 || !keys[0].Equal(&rotated.PublicKey) {
		t.Fatalf("the replica names %d operator keys, not the rotated one", len(keys))
	}
	// A token minted right after the replica started is refused for now
	// (503, retry), any other refusal for good (401).
	for err, want := range map[error]int{fmt.Errorf("%w: now", operatorauth.ErrTokenBeforeStart): http.StatusServiceUnavailable, errors.New("no"): http.StatusUnauthorized} {
		rec := httptest.NewRecorder()
		s.node(0).Handler(func(*http.Request, []byte, []*ecdsa.PublicKey) error { return err }).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, StoreCredentialPath, strings.NewReader("x")))
		if rec.Code != want {
			t.Errorf("refused with %v: %d, want %d", err, rec.Code, want)
		}
	}
}

// A body that is not the JSON a route takes is refused with 400, one over
// its cap with 413, and neither reaches the replica.
func TestMalformedBodiesAreRefused(t *testing.T) {
	s := newSet(t, 1)
	h := s.node(0).Handler(func(*http.Request, []byte, []*ecdsa.PublicKey) error { return nil })
	post := func(path, body string, want int) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		if rec.Code != want {
			t.Errorf("POST %s with %.12q: %d, want %d", path, body, rec.Code, want)
		}
	}
	for path, limit := range map[string]int{GenesisPath: cdschain.MaxEntryBytes, HandoffPath: 0, GossipPath: 64 << 10, EntriesPath: cdschain.MaxEntryBytes} {
		post(path, "not json", http.StatusBadRequest)
		post(path, `{"unknown": 1}`, http.StatusBadRequest)
		if limit > 0 {
			post(path, strings.Repeat(" ", limit+1), http.StatusRequestEntityTooLarge)
		}
	}
	if p, _ := s.node(0).Pending(true); p == nil {
		t.Fatal("a refused body changed the pending replica")
	}
}

// A halted replica still serves the chain it holds, so an operator can read
// the branches of a fork when every replica halted. The entries verify by
// signature; a halted replica confirms no head (Status.Serving).
func TestHaltedReplicaServesItsChain(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	head := s.write(0)
	n := s.node(0)
	n.mu.Lock()
	n.haltLocked(Fork{Seq: head.Seq, Mine: head.Hash, Theirs: cdschain.Hash{9}, Source: "a test"})
	n.mu.Unlock()
	if _, err := s.serves(0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("negative control: a halted replica served: %v", err)
	}
	rec := httptest.NewRecorder()
	n.Handler(func(*http.Request, []byte, []*ecdsa.PublicKey) error { return nil }).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ChainPath+"?from=0", nil))
	var page Chain
	if err := json.Unmarshal(rec.Body.Bytes(), &page); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("GET %s: %d %s", ChainPath, rec.Code, rec.Body)
	}
	if page.Head != head || uint64(len(page.Entries)) != head.Seq+1 || page.Entries[head.Seq].Hash() != head.Hash {
		t.Fatalf("served head %+v and %d entries, not the held chain to %+v", page.Head, len(page.Entries), head)
	}
	if n.Status().Serving == "" {
		t.Fatal("a halted replica reports it serves")
	}
}

// Peers that answer but hold only an older head do not confirm a write.
func TestStalePeersDoNotConfirm(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	stale := s.store.Clone()
	s.node(1).setStore(stale)
	s.node(2).setStore(stale)
	s.fault(0, true, 0) // the peers' own pings cannot fetch it from the writer
	if _, done, err := s.node(0).commit(context.Background(), fixed(s.entry(s.node(0).State().Head, 1)), false); err != nil || done {
		t.Fatalf("done=%v %v while no peer could hold the entry", done, err)
	}
}

// Model fix 1: a replayed pong (another round's nonce) does not renew
// freshness.
func TestReplayedPongIsNotFresh(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	s.mu.Lock()
	s.replay = map[int][]byte{1: nil}
	s.mu.Unlock()
	s.fault(2, true, 0)
	s.waitFor("slot 0 to refuse on replayed pongs", func() bool { _, err := s.serves(0); return errors.Is(err, ErrUnavailable) })
}

// A pong not signed by the slot's member key does not count.
func TestForeignSignedPongIsNotFresh(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	stranger := newKey(t)
	s.mu.Lock()
	s.forge = func(slot int, _ *Note) *ecdsa.PrivateKey {
		if slot == 1 {
			return stranger
		}
		return nil
	}
	s.mu.Unlock()
	s.fault(2, true, 0)
	s.waitFor("slot 0 to refuse on foreign pongs", func() bool { _, err := s.serves(0); return errors.Is(err, ErrUnavailable) })
}

// A write a majority holds is still not done when its round halts the
// writer on another entry at its seq.
func TestWriteHaltedInItsRoundIsNotDone(t *testing.T) {
	s := newSet(t, 5)
	s.bootstrap()
	next := s.node(0).State().Head.Seq + 1
	s.mu.Lock()
	s.forge = func(slot int, n *Note) *ecdsa.PrivateKey {
		if slot >= 3 && n.Head.Seq >= next {
			n.Head = cdschain.Head{V: 1, Cluster: "lane", Seq: next, Hash: cdschain.Hash{7}}
			return s.nodes[slot].member
		}
		return nil
	}
	s.mu.Unlock()
	if _, done, err := s.node(0).commit(context.Background(), fixed(s.entry(s.node(0).State().Head, 1)), false); err != nil || done {
		t.Fatalf("done=%v %v though the round showed another entry at seq %d", done, err, next)
	}
	if s.node(0).halted() == nil {
		t.Fatal("the writer did not halt")
	}
}

// A store head above the held chain is walked, never taken
// as held because its hash is zero.
func TestZeroHashStoreHeadIsRefused(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	held := s.node(0).State().Head
	raw, _ := json.Marshal(cdschain.Head{V: 1, Cluster: "lane", Seq: held.Seq + 5})
	s.setHead(raw)
	if _, err := s.serves(0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("served over a store head with a zero hash: %v", err)
	}
}

// A member's pong head above the held chain with a zero hash is not in the
// chain: it counts neither as fresh nor as a holder.
func TestZeroHashPongHeadIsNotHeld(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	held := s.node(0).State().Head
	if err := s.node(0).learn(cdschain.Head{V: 1, Cluster: "lane", Seq: held.Seq + 5}, nil, "a pong"); err == nil {
		t.Fatal("a zero-hash pong head above the chain was taken as held")
	}
	if err := s.node(0).learn(held, nil, "a pong"); err != nil {
		t.Fatalf("negative control: the held head: %v", err)
	}
}

// A read takes the store head first: a write another replica made is
// served at once, before any gossip round.
func TestReadTakesTheStoreHeadFirst(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	s.node(0).cancel()
	time.Sleep(T)
	head := s.node(0).State().Head
	e := s.entry(head, 1)
	data, _ := e.Encode()
	old, _ := s.store.GetHead(context.Background())
	next, _ := json.Marshal(cdschain.Head{V: 1, Cluster: "lane", Seq: head.Seq + 1, Hash: e.Hash()})
	_ = s.store.PutEntry(context.Background(), e.Hash(), data)
	if err := s.store.CASHead(context.Background(), old, next); err != nil {
		t.Fatal(err)
	}
	if got, err := s.serves(0); err != nil || got.Hash != e.Hash() {
		t.Fatalf("served %+v %v, not the store's newer head", got, err)
	}
}

// Start refuses a genesis that no launch operator key signed, that does
// not name this replica at its slot, or that names another CA key; and a
// replica whose store holds a chain is no genesis. Each case breaks one rule.
func TestStartRefusals(t *testing.T) {
	s := newSet(t, 1)
	p, _ := s.node(0).Pending(false)
	stranger := newKey(t)
	other, _ := cdschain.PublicKeyPEM(&newKey(t).PublicKey)
	genesis := func(signer *ecdsa.PrivateKey, member, ca string) []cdschain.Entry {
		opPEM, _ := cdschain.PublicKeyPEM(&signer.PublicKey)
		payload, _ := json.Marshal(cdschain.Genesis{Endpoints: endpoints(1), Members: []string{member}, OperatorKeys: opPEM, CAKey: ca,
			Accepted: []cdschain.Build{{Measurements: buildA, Version: "v1.0.0"}}})
		e, err := cdschain.Sign(signer, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
		if err != nil {
			t.Fatal(err)
		}
		return []cdschain.Entry{e}
	}
	for name, chain := range map[string][]cdschain.Entry{
		"another operator": genesis(stranger, p.Member, p.CAKey),
		"another member":   genesis(s.operator, other, p.CAKey),
		"another CA key":   genesis(s.operator, p.Member, other),
	} {
		if err := s.node(0).Start(Handoff{Entries: chain}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	s.mu.Lock()
	s.nodes[0].joining = true
	s.mu.Unlock()
	if err := s.node(0).Start(Handoff{Entries: genesis(s.operator, p.Member, p.CAKey)}); !errors.Is(err, ErrNotPending) {
		t.Errorf("a replica whose store holds a chain took a genesis: %v", err)
	}
	s.mu.Lock()
	s.nodes[0].joining = false
	s.mu.Unlock()
	if err := s.node(0).Start(Handoff{Entries: genesis(s.operator, p.Member, p.CAKey)}); err != nil {
		t.Fatalf("negative control: %v", err)
	}
}

// The CA key travels sealed to the joiner's member key.
func TestHandoffSealsTheKeyToTheJoiner(t *testing.T) {
	s := newSet(t, 3)
	var leaked atomic.Bool
	s.mu.Lock()
	s.onAttested = func(req *http.Request) {
		if req.URL.Path == HandoffPath && req.Body != nil {
			body, _ := io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(body))
			var h Handoff
			if json.Unmarshal(body, &h) == nil && bytes.Contains(h.CAKey, []byte("PRIVATE KEY")) {
				leaked.Store(true)
			}
		}
	}
	s.mu.Unlock()
	s.bootstrap()
	if leaked.Load() {
		t.Fatal("the CA key left in the clear")
	}
}

// A replica behind the head an entry follows refuses it with 503, not 409:
// a 409 says the head moved past the entry's prev.
func TestBehindReplicaDoesNotAnswerConflict(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	stale := s.store.Clone()
	s.node(2).setStore(stale)
	s.node(2).cancel() // no rounds: it learns nothing from its peers
	time.Sleep(T)
	head := s.write(0)
	_, _, err := s.node(2).commit(context.Background(), fixed(s.entry(head, 1)), false)
	if errors.Is(err, ErrConflict) {
		t.Fatalf("a replica behind answered a conflict: %v", err)
	}
}

// hangingStore holds every head read until release is closed, ignoring the
// read's deadline, as a store whose API server is not up yet.
type hangingStore struct {
	Store
	entered chan struct{}
	release chan struct{}
}

func (h *hangingStore) GetHead(context.Context) ([]byte, error) {
	select {
	case h.entered <- struct{}{}:
	default:
	}
	<-h.release
	return nil, errors.New("no answer")
}

// A pending replica whose store read hangs still answers: findChain reads
// the store without r.mu (Replica.mu).
func TestSlowStoreBlocksNoPendingAnswer(t *testing.T) {
	s := newSet(t, 1)
	n := s.node(0)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	n.setStore(&hangingStore{Store: s.store, entered: entered, release: release})
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the store was never read")
	}
	answered := make(chan error, 1)
	go func() {
		_, err := n.Pending(false)
		answered <- err
	}()
	select {
	case err := <-answered:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * T):
		t.Fatal("Pending waited for the store read")
	}
}

// downStore fails every head read while down is set.
type downStore struct {
	Store
	down atomic.Bool
}

func (d *downStore) GetHead(ctx context.Context) ([]byte, error) {
	if d.down.Load() {
		return nil, errors.New("connection refused")
	}
	return d.Store.GetHead(ctx)
}

// abandonedStore holds a head read whose context carries abandonKey until
// that context ends, after closing the channel the key names.
type abandonedStore struct{ Store }

type abandonKey struct{}

func (a abandonedStore) GetHead(ctx context.Context) ([]byte, error) {
	if entered, ok := ctx.Value(abandonKey{}).(chan struct{}); ok {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return a.Store.GetHead(ctx)
}

// A read its caller abandons says nothing about the store: the caller is
// refused, and the replica still reports that it serves. A store that fails
// for a reason of its own is a fault whoever asked.
func TestAnAbandonedReadIsNoStoreFault(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	n := s.node(0)
	n.setStore(abandonedStore{s.store})
	entered := make(chan struct{})
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), abandonKey{}, entered))
	go func() {
		<-entered
		cancel()
	}()
	if _, err := n.Current(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a read its caller abandoned: %v", err)
	}
	if st := n.Status(); st.Serving != "" || st.StoreError != "" {
		t.Fatalf("status after an abandoned read: serving %q, store_error %q", st.Serving, st.StoreError)
	}

	down := &downStore{Store: s.store}
	down.down.Store(true)
	n.setStore(down)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := n.Current(gone); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a failed read whose caller had gone: %v", err)
	}
	if st := n.Status(); !strings.Contains(st.Serving, "connection refused") {
		t.Fatalf("status after a failed read whose caller had gone: serving %q", st.Serving)
	}
}

// A replica whose store read fails, or that has no store credential, refuses
// every read, and its status says so: a reader takes no head from it.
func TestStatusNamesAStoreFault(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	n := s.node(0)
	pin := cdschain.Head{Seq: 0, Hash: s.genesis.Hash()}
	store := &downStore{Store: s.store}
	n.setStore(store)
	if _, err := s.follow(&pin, nil); err != nil {
		t.Fatalf("negative control: follow before the fault: %v", err)
	}

	store.down.Store(true)
	var st Status
	s.waitFor("the store fault in status", func() bool {
		st = n.Status()
		return st.StoreError != ""
	})
	if st.Serving != st.StoreError {
		t.Fatalf("status during the fault: serving %q, store_error %q", st.Serving, st.StoreError)
	}
	if st.Held == nil || st.Halted != "" || st.Fork != nil {
		t.Fatalf("a store fault halted the replica or dropped its head: %+v", st)
	}
	if _, err := s.serves(0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a read during the fault: %v", err)
	}
	if _, err := s.follow(&pin, nil); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("a reader followed a replica whose store read fails: %v", err)
	}

	// A read begun before the store answered again may still report its failure.
	store.down.Store(false)
	s.waitFor("the replica to report that it serves", func() bool {
		st = n.Status()
		return st.Serving == "" && st.StoreError == ""
	})
	s.waitFor("a reader to follow again", func() bool {
		_, err := s.follow(&pin, nil)
		return err == nil
	})

	n.setStore(nil)
	if _, err := s.serves(0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a read without a store credential: %v", err)
	}
	if st := n.Status(); !strings.Contains(st.Serving, "no store credential yet") {
		t.Fatalf("status without a store credential: serving %q", st.Serving)
	}
	if _, err := s.follow(&pin, nil); err == nil {
		t.Fatal("a reader followed a replica without a store credential")
	}
}

// A replica still on the dropped branch, which never saw the kept entry, is
// resolved too: it drops its entry rather than refusing, so the set
// converges. One holding a third entry refuses.
func TestResolveDropsAnUnseenFork(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	head := s.write(0)
	keep := cdschain.Hash{7}
	if err := s.node(0).Resolve(head.Seq, keep, cdschain.Hash{8}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a resolution naming neither held entry: %v", err)
	}
	s.node(0).mu.Lock()
	s.node(0).done = nil
	s.node(0).mu.Unlock()
	if err := s.node(0).Resolve(head.Seq, keep, head.Hash); err != nil {
		t.Fatalf("dropping the held entry: %v", err)
	}
	if s.node(0).State().Head.Seq != head.Seq-1 {
		t.Fatal("the dropped entry is still held")
	}
}

// A replica whose store names an older head than a member's latest pong
// refuses a write before its swap: on a withholding store the write could
// take a seq the set already took.
func TestWriteRefusedBelowAGossipedHead(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	stale := s.store.Clone()
	s.node(2).setStore(stale)
	s.node(2).cancel() // no rounds: only the pong set below
	time.Sleep(T)
	old := s.node(2).State().Head
	head := s.write(0)
	n := s.node(2)
	n.mu.Lock()
	n.heard[0] = heard{key: n.state.Members[0], at: time.Now(), seq: head.Seq}
	n.mu.Unlock()
	if _, _, err := n.commit(context.Background(), fixed(s.entry(old, 2)), false); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a write below a gossiped head: %v", err)
	}
	raw, _ := stale.GetHead(context.Background())
	var h cdschain.Head
	if json.Unmarshal(raw, &h) != nil || h != old {
		t.Fatalf("the withholding store moved to %s", raw)
	}
}

// A replica restarted at its slot (a new member key, so its giver writes a
// member entry) rejoins a chain of 1000 entries within 40 gossip intervals while
// another writer keeps the head moving.
func TestRestartedReplicaRejoinsUnderWriteLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSet(t, 3)
		s.bootstrap()
		ctx := context.Background()
		head := s.storeHead()
		old, _ := s.store.GetHead(ctx)
		for range 1000 {
			e := s.entry(head, 1)
			data, _ := e.Encode()
			_ = s.store.PutEntry(ctx, e.Hash(), data)
			head = cdschain.Head{V: 1, Cluster: "lane", Seq: head.Seq + 1, Hash: e.Hash()}
		}
		next, _ := json.Marshal(head)
		if err := s.store.CASHead(ctx, old, next); err != nil {
			t.Fatal(err)
		}
		s.waitFor("the set to hold 1000 entries", func() bool { h, err := s.serves(1); return err == nil && h.Seq >= head.Seq })
		stop := make(chan struct{})
		var writes atomic.Int64
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(T / 4)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
				}
				n := s.node(1)
				if _, done, err := n.Submit(context.Background(), s.entry(n.State().Head, 1)); err == nil && done {
					writes.Add(1)
				}
			}
		}()
		defer func() {
			close(stop)
			wg.Wait()
		}()
		// The joiner's attested calls answer slowly, as a real attestation
		// does: a head the giver read before one is stale after it.
		s.mu.Lock()
		s.onAttested = func(req *http.Request) {
			if req.URL.Host != "r2:8443" {
				return
			}
			select {
			case <-stop:
				return
			default:
			}
			timer := time.NewTimer(3 * T)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-stop:
			}
		}
		s.mu.Unlock()
		time.Sleep(5 * T)
		beforeWrites := writes.Load()
		start := time.Now()
		s.boot(2, buildA)
		var err error
		for _, err = s.serves(2); err != nil && time.Since(start) < 100*T; _, err = s.serves(2) {
			time.Sleep(T / 4)
		}
		took := time.Since(start)
		afterWrites := writes.Load()
		if err != nil {
			t.Fatalf("the restarted replica did not serve within %s under write load: %v", took, err)
		}
		if took > 40*T {
			t.Fatalf("the restarted replica took %s to serve under write load (limit %s)", took, 40*T)
		}
		if afterWrites <= beforeWrites {
			t.Fatalf("background writer committed no entries while slot 2 rejoined (writes stayed at %d)", afterWrites)
		}
	})
}

// A giver writes a joiner's member entry only at a head that accepts
// the builds the join was attested under, though it signs at the head it
// reads: here the joiner's build is evicted on the store while its join
// call runs.
func TestJoinerEvictedDuringItsJoinIsNotWritten(t *testing.T) {
	s := newSet(t, 3, buildA, buildA, buildB)
	s.bootstrap(buildA, buildB)
	var once sync.Once
	s.mu.Lock()
	s.onAttested = func(req *http.Request) {
		if req.Method == http.MethodGet && req.URL.Host == "r2:8443" {
			once.Do(func() { s.storeWrite(s.accepted(s.storeHead(), buildA)) })
		}
	}
	s.mu.Unlock()
	joiner := s.boot(2, buildB)
	time.Sleep(10 * T)
	for slot := range 2 {
		if s.node(slot).State().Members[2] == joiner.memberPEM {
			t.Fatalf("replica %d names a joiner of an evicted build as a member", slot)
		}
	}
}

// A replica not told its slot learns it from the endpoint that answers with
// its own member key, then joins and serves like any other. One that no
// endpoint answers for learns none and takes no keys.
func TestReplicaLearnsItsSlot(t *testing.T) {
	s := newSet(t, 3)
	s.unslotted = true
	for slot := range 3 {
		s.boot(slot, buildA)
	}
	stray, err := New(Config{Cluster: "lane", Endpoints: endpoints(3), Self: -1, Gossip: T, PeerTimeout: T, Peer: &http.Client{Transport: s.transport(nil, nil)}}, s.store)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go stray.Run(ctx)
	s.waitFor("every replica to learn its slot", func() bool {
		return s.node(0).slot() == 0 && s.node(1).slot() == 1 && s.node(2).slot() == 2
	})
	s.bootstrap()
	if got, err := stray.slot(), stray.Start(Handoff{Entries: []cdschain.Entry{s.genesis}}); got != -1 || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a replica at no endpoint: slot %d, start %v", got, err)
	}
}

// A store read that did not verify leaves nothing behind for a write to judge
// a member by: the write compares a pong with the head its own read verified.
func TestUnverifiedStoreHeadKeepsAMemberAhead(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	n := s.node(2)
	stale := s.store.Clone()
	n.setStore(stale) // the store withholds the write below from this replica
	n.cancel()        // no rounds: only the pong set below
	time.Sleep(T)
	old := n.State().Head
	head := s.write(0)
	bogus, _ := json.Marshal(cdschain.Head{V: cdschain.Version, Cluster: "lane", Seq: head.Seq + 1000, Hash: cdschain.Hash{1}})
	if _, _, err := n.reconcileRead(context.Background(), stale, 0, bogus); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a head that names no entry: %v", err)
	}
	n.mu.Lock()
	n.heard[0] = heard{key: n.state.Members[0], at: time.Now(), seq: head.Seq}
	below, at := n.memberAheadSeqLocked(old.Seq), n.memberAheadSeqLocked(head.Seq)
	n.mu.Unlock()
	if below != head.Seq || at != 0 {
		t.Fatalf("ahead of %d = %d, ahead of %d = %d", old.Seq, below, head.Seq, at)
	}
	if _, _, err := n.commit(context.Background(), fixed(s.entry(old, 2)), false); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "gossiped head") {
		t.Fatalf("a write below a gossiped head after an unverified read: %v", err)
	}
}

// repairLosingStore loses every swap to the head seq it names, as a store
// whose head object changed under a repair does.
type repairLosingStore struct {
	Store
	seq uint64
}

func (l repairLosingStore) CASHead(ctx context.Context, old, next []byte) error {
	var h cdschain.Head
	if json.Unmarshal(next, &h) == nil && h.Seq == l.seq {
		return ErrConflict
	}
	return l.Store.CASHead(ctx, old, next)
}

// A write follows the head the store is swapped from: while the store stays
// behind the replica's own head, no entry is written past the gap.
func TestWriteWaitsForTheStoreToHoldItsHead(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	n := s.node(0)
	n.cancel() // no rounds: the store is repaired by the write's own read only
	time.Sleep(T)
	old := n.State().Head
	n.setStore(repairLosingStore{Store: s.store, seq: old.Seq + 1})
	if err := n.adopt([]cdschain.Entry{s.entry(old, 1)}, "a peer"); err != nil {
		t.Fatal(err)
	}
	_, _, err := n.commit(context.Background(), func(state *cdschain.State) (cdschain.Entry, error) {
		return s.entry(state.Head, 2), nil
	}, false)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a write past a head the store does not hold: %v", err)
	}
	raw, _ := s.store.GetHead(context.Background())
	var h cdschain.Head
	if json.Unmarshal(raw, &h) != nil || h != old {
		t.Fatalf("the store moved to %s past the entry it lacks", raw)
	}
}

// A write is judged by what the store held when read, not by the head the
// replica then wrote forward: a store behind a member's pong refuses the
// write even after the replica repaired it.
func TestWriteRefusedWhenTheStoreWasBehindAGossipedHead(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	n := s.node(2)
	stale := s.store.Clone()
	n.setStore(stale)
	n.cancel() // no rounds: only the pong and the entry set below
	time.Sleep(T)
	old := n.State().Head
	e := s.entry(old, 1)
	if _, done, err := s.node(0).Submit(context.Background(), e); err != nil || !done {
		t.Fatalf("write: done=%v %v", done, err)
	}
	if err := n.adopt([]cdschain.Entry{e}, "a peer"); err != nil {
		t.Fatal(err)
	}
	head := n.State().Head
	n.mu.Lock()
	n.heard[0] = heard{key: n.state.Members[0], at: time.Now(), seq: head.Seq}
	n.mu.Unlock()
	_, _, err := n.commit(context.Background(), func(state *cdschain.State) (cdschain.Entry, error) {
		return s.entry(state.Head, 2), nil
	}, false)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "gossiped head") {
		t.Fatalf("a write after a store read below a gossiped head: %v", err)
	}
	raw, _ := stale.GetHead(context.Background())
	var h cdschain.Head
	if json.Unmarshal(raw, &h) != nil || h.Seq > head.Seq {
		t.Fatalf("the withholding store moved to %s", raw)
	}
}

// refusing is a Writers that refuses every operator key set naming key.
func refusing(key *ecdsa.PrivateKey) func([]*ecdsa.PublicKey) error {
	return func(keys []*ecdsa.PublicKey) error {
		for _, k := range keys {
			if k.Equal(&key.PublicKey) {
				return errors.New("a forbidden writer")
			}
		}
		return nil
	}
}

// operatorKeys is an operator-keys entry naming pem at seq, after prev.
func operatorKeys(t *testing.T, signer *ecdsa.PrivateKey, prev cdschain.Hash, seq uint64, pem string) cdschain.Entry {
	t.Helper()
	payload, _ := json.Marshal(cdschain.OperatorKeys{Keys: pem})
	e, err := cdschain.Sign(signer, cdschain.Body{Cluster: "lane", Seq: seq, Prev: prev, Type: cdschain.TypeOperatorKeys, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// A replica holds every operator key set to Writers before it holds a state
// that names it: a genesis's, and an operator-keys entry's on replay, even
// when a later entry signed by the refused key removes it again.
func TestWritersCheckedOnEveryInstalledChain(t *testing.T) {
	s := newSet(t, 1)
	forbidden := newKey(t)
	s.node(0).cfg.Writers = refusing(forbidden)
	p, _ := s.node(0).Pending(false)
	badPEM, _ := cdschain.PublicKeyPEM(&forbidden.PublicKey)
	genesis := func(keys string) cdschain.Entry {
		payload, _ := json.Marshal(cdschain.Genesis{Endpoints: endpoints(1), Members: []string{p.Member}, OperatorKeys: keys, CAKey: p.CAKey,
			Accepted: []cdschain.Build{{Measurements: buildA, Version: "v1.0.0"}}})
		return s.sign(cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	}
	if err := s.node(0).Start(Handoff{Entries: []cdschain.Entry{genesis(s.opPEM + badPEM)}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a genesis naming a refused operator key: %v", err)
	}
	if got, _ := s.node(0).Pending(false); got == nil {
		t.Fatal("the refused genesis did not leave the replica pending")
	}
	g := genesis(s.opPEM)
	if err := s.node(0).Start(Handoff{Entries: []cdschain.Entry{g}}); err != nil {
		t.Fatalf("negative control: %v", err)
	}

	add := operatorKeys(t, s.operator, g.Hash(), 1, s.opPEM+badPEM)
	drop := operatorKeys(t, forbidden, add.Hash(), 2, s.opPEM)
	if _, err := cdschain.Verify([]cdschain.Entry{g, add, drop}); err != nil {
		t.Fatalf("the chain's own rules must accept the replayed entries: %v", err)
	}
	if _, err := s.node(0).verify([]cdschain.Entry{g, add, drop}); err == nil {
		t.Error("a chain that passed through a refused operator key verified")
	}
	if err := s.node(0).adopt([]cdschain.Entry{add, drop}, "peer"); !errors.Is(err, ErrInvalid) {
		t.Errorf("adopting an entry that names a refused operator key: %v", err)
	}
	if head := s.node(0).State().Head; head.Hash != g.Hash() {
		t.Errorf("the replica moved to %+v", head)
	}
	// Submit refuses it before the store changes, with no Validate set.
	s.waitServing(0)
	if _, _, err := s.node(0).Submit(context.Background(), add); !errors.Is(err, ErrInvalid) {
		t.Errorf("submitting an entry that names a refused operator key: %v", err)
	}
	var stored cdschain.Head
	held, err := s.store.GetHead(context.Background())
	if err != nil || json.Unmarshal(held, &stored) != nil || stored.Hash != g.Hash() {
		t.Errorf("the store head moved to %s (%v)", held, err)
	}
	if data, err := s.store.GetEntry(context.Background(), add.Hash()); err != nil || data != nil {
		t.Errorf("the refused entry was put in the store (%v)", err)
	}
	// The same entry at the store's head stops the replica without a halt,
	// as a store fault and not an invalid entry of the caller's, and its
	// status names the seq; it serves again from a head it holds.
	s.storeWrite(add)
	if _, err := s.serves(0); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrInvalid) {
		t.Errorf("serving under a store head that names a refused operator key: %v", err)
	}
	if st := s.node(0).Status(); st.Fork != nil || !strings.Contains(st.StoreError, "after entry 1") || st.Serving != st.StoreError || st.Held.Hash != g.Hash() {
		t.Errorf("status under the refused store head: %+v", st)
	}
	s.setHead(held)
	s.waitServing(0)
	// So it does from a store with no head, which it writes forward.
	s.storeWrite(add)
	if _, err := s.serves(0); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("serving under the refused store head again: %v", err)
	}
	s.setHead(nil)
	s.waitServing(0)
	if head := s.storeHead(); head.Hash != g.Hash() {
		t.Errorf("the replica wrote %+v over the store with no head", head)
	}
}

func TestKubeTamperedEntryReturnsUnavailableAndRecovers(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	s.node(0).cancel()
	time.Sleep(T)
	ctx := context.Background()
	client := fake.NewClientset()
	kube := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}
	for _, e := range s.chainOf(0) {
		raw, _ := e.Encode()
		if err := kube.PutEntry(ctx, e.Hash(), raw); err != nil {
			t.Fatal(err)
		}
	}
	head0 := s.node(0).State().Head
	head0Bytes, _ := json.Marshal(head0)
	if err := kube.CASHead(ctx, nil, head0Bytes); err != nil {
		t.Fatal(err)
	}
	s.node(0).setStore(kube)

	next := s.entry(head0, 1)
	nextRaw, _ := next.Encode()
	nextGz, err := CompressKubeEntry(nextRaw)
	if err != nil {
		t.Fatal(err)
	}
	head1 := cdschain.Head{V: cdschain.Version, Cluster: "lane", Seq: head0.Seq + 1, Hash: next.Hash()}
	head1Bytes, _ := json.Marshal(head1)
	if err := kube.CASHead(ctx, head0Bytes, head1Bytes); err != nil {
		t.Fatal(err)
	}
	name := "cds-lane-e-" + next.Hash().String()
	otherRaw, _ := s.entry(head0, 2).Encode()
	wrongHashGz, err := CompressKubeEntry(otherRaw)
	if err != nil {
		t.Fatal(err)
	}
	for caseName, tampered := range map[string][]byte{
		"corrupt gzip": {0x1f, 0x8b, 0x08, 0x00, 0x00},
		"gzip bomb":    gzipBomb(t, 128<<20),
		"wrong hash":   wrongHashGz,
	} {
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			BinaryData: map[string][]byte{kubeEntryGzipKey: tampered},
		}
		if _, err := kube.ConfigMaps.Create(ctx, cm, metav1.CreateOptions{}); err != nil {
			if _, err := kube.ConfigMaps.Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.serves(0); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%s: served tampered entry: %v", caseName, err)
		}
		if st := s.node(0).Status(); s.node(0).halted() != nil || st.StoreError == "" {
			t.Fatalf("%s: unexpected halt or empty StoreError: %+v", caseName, st)
		}
	}
	good := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		BinaryData: map[string][]byte{kubeEntryGzipKey: nextGz},
	}
	if _, err := kube.ConfigMaps.Update(ctx, good, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.serves(0); err != nil || got != head1 {
		t.Fatalf("recovery failed: head=%+v err=%v", got, err)
	}
	if st := s.node(0).Status(); st.StoreError != "" || s.node(0).halted() != nil {
		t.Fatalf("stale error after recovery: %+v", st)
	}
}

type walkBarrierStore struct {
	Store
	headCalls  atomic.Int64
	entryCalls atomic.Int64
	active     atomic.Int64
	maxActive  atomic.Int64
	entered    chan struct{}
	release    chan struct{}
}

func (w *walkBarrierStore) GetHead(ctx context.Context) ([]byte, error) {
	w.headCalls.Add(1)
	return w.Store.GetHead(ctx)
}

func (w *walkBarrierStore) GetEntry(ctx context.Context, h cdschain.Hash) ([]byte, error) {
	w.entryCalls.Add(1)
	cur := w.active.Add(1)
	for prev := w.maxActive.Load(); cur > prev && !w.maxActive.CompareAndSwap(prev, cur); prev = w.maxActive.Load() {
	}
	defer w.active.Add(-1)
	select {
	case w.entered <- struct{}{}:
	default:
	}
	select {
	case <-w.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return w.Store.GetEntry(ctx, h)
}

func TestConcurrentWalksCoalesceAndIsolateCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSet(t, 1)
		s.bootstrap()
		s.node(0).cancel()
		synctest.Wait()
		next := s.entry(s.node(0).State().Head, 1)
		s.storeWrite(next)

		barrier := &walkBarrierStore{
			Store:   s.store,
			entered: make(chan struct{}, 4),
			release: make(chan struct{}),
		}
		s.node(0).setStore(barrier)

		ctx1, cancel1 := context.WithCancel(context.Background())
		errCh1 := make(chan error, 1)
		errCh2 := make(chan error, 1)
		go func() { _, err := s.node(0).Current(ctx1); errCh1 <- err }()
		<-barrier.entered
		go func() { _, err := s.node(0).Current(context.Background()); errCh2 <- err }()
		synctest.Wait()

		cancel1()
		if err := <-errCh1; !errors.Is(err, context.Canceled) {
			t.Fatalf("caller 1 err = %v, want context.Canceled", err)
		}
		if st := s.node(0).Status(); st.StoreError != "" {
			t.Fatalf("caller cancellation polluted StoreError: %q", st.StoreError)
		}
		close(barrier.release)
		if err := <-errCh2; err != nil {
			t.Fatalf("caller 2 failed after caller 1 canceled: %v", err)
		}
		if barrier.headCalls.Load() != 2 || barrier.entryCalls.Load() != 1 {
			t.Fatalf("GetHead=%d GetEntry=%d, want 2 and 1", barrier.headCalls.Load(), barrier.entryCalls.Load())
		}
		if got := s.node(0).State().Head.Hash; got != next.Hash() {
			t.Fatalf("replica head = %s, want %s", got, next.Hash())
		}
	})
}

func TestDistinctWalksBoundedBySemaphore(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	s.node(0).cancel()
	time.Sleep(T)
	base := s.node(0).State().Head

	barrier := &walkBarrierStore{
		Store:   s.store,
		entered: make(chan struct{}, 8),
		release: make(chan struct{}),
	}
	var wg sync.WaitGroup
	for i := range 4 {
		e := s.entry(base, i+1)
		h := cdschain.Head{V: cdschain.Version, Cluster: "lane", Seq: base.Seq + 1, Hash: e.Hash()}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s.node(0).walkStore(context.Background(), barrier, 0, h, base.Seq+1)
		}()
	}
	for range maxConcurrentWalks {
		<-barrier.entered
	}
	time.Sleep(20 * time.Millisecond)
	if got := barrier.maxActive.Load(); got != maxConcurrentWalks {
		close(barrier.release)
		wg.Wait()
		t.Fatalf("concurrent distinct walks = %d, want %d", got, maxConcurrentWalks)
	}
	close(barrier.release)
	wg.Wait()
}

type staticWalkStore struct {
	Store
	entries map[cdschain.Hash][]byte
}

func (s staticWalkStore) GetEntry(_ context.Context, h cdschain.Hash) ([]byte, error) {
	return s.entries[h], nil
}

func TestWalkByteBudgetEnforcedOnFinalMeetingEntry(t *testing.T) {
	t.Parallel()
	const count = maxWalkBytes/cdschain.MaxEntryBytes + 1
	entries := make(map[cdschain.Hash][]byte, count)
	prev := cdschain.Hash{1}
	meets := func(seq uint64, p cdschain.Hash) bool { return seq == 1 && p == prev }

	build := func(finalExtra int) cdschain.Head {
		clear(entries)
		curPrev := prev
		perOther := maxWalkBytes / count
		finalTarget := maxWalkBytes - perOther*(count-1) + finalExtra
		for seq := uint64(1); seq <= count; seq++ {
			target := perOther
			if seq == 1 {
				target = finalTarget
			}
			body, _ := json.Marshal(cdschain.Body{V: 1, Cluster: "lane", Seq: seq, Prev: curPrev, Type: cdschain.TypeOperatorKeys, Payload: json.RawMessage(`{"keys":""}`)})
			e := cdschain.Entry{Body: body, Sig: "x"}
			raw, _ := e.Encode()
			if len(raw) > target || target > cdschain.MaxEntryBytes {
				t.Fatalf("entry %d target %d out of [%d, %d]", seq, target, len(raw), cdschain.MaxEntryBytes)
			}
			padded := append(raw, bytes.Repeat([]byte{' '}, target-len(raw))...)
			entries[e.Hash()] = padded
			curPrev = e.Hash()
		}
		return cdschain.Head{V: 1, Cluster: "lane", Seq: count, Hash: curPrev}
	}

	okHead := build(0)
	got, err := walk(context.Background(), staticWalkStore{entries: entries}, okHead, 1, meets)
	if err != nil || len(got) != count {
		t.Fatalf("exact maxWalkBytes walk: len=%d err=%v", len(got), err)
	}
	overHead := build(1)
	if _, err := walk(context.Background(), staticWalkStore{entries: entries}, overHead, 1, meets); err == nil {
		t.Fatal("walk accepted final meeting entry exceeding maxWalkBytes by 1 byte")
	}
}

func TestHTTPEntriesReturns422OnEntryTooLarge(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	st := &tooSmallStore{Store: NewMemory()}
	s.node(0).setStore(st)
	s.waitFor("store written forward", func() bool { raw, _ := st.GetHead(context.Background()); return raw != nil })
	st.armed.Store(true)

	e := s.entry(s.node(0).State().Head, 1)
	body, _ := e.Encode()
	req := httptest.NewRequest(http.MethodPost, EntriesPath, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.node(0).handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), ErrEntryTooLarge.Error()) {
		t.Fatalf("POST %s = %d %q, want 422 containing %q", EntriesPath, rec.Code, rec.Body.String(), ErrEntryTooLarge)
	}
}
