package taha

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// An idle replica reads its store every T/2, with no client asking: that
// read writes a rolled-back store forward and notices another chain.
func TestIdleReplicaReadsTheStoreEveryHalfT(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	counting := &countingStore{Store: s.store}
	s.node(0).setStore(counting)
	time.Sleep(10 * T)
	if n := counting.reads.Load(); n < 10 {
		t.Fatalf("%d store reads in 10 T, want one every T/2", n)
	}
}

// A pending replica whose store already holds a chain waits for a giver:
// it no longer offers itself for a genesis, but still publishes its key.
func TestPendingReplicaOverAChainIsNoGenesis(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	n := s.boot(0, buildA)
	s.waitFor("the new instance to find the store's chain", func() bool {
		p, err := n.Pending(true)
		return err == nil && p == nil
	})
	if p, err := n.Pending(false); err != nil || p == nil {
		t.Fatalf("a joiner publishes nothing for a giver: %v", err)
	}
}

// A ping asks only for the entries after the pinger's head: a replica
// behind it, which holds none of them, sends none back.
func TestPongCarriesOnlyEntriesAfterThePingersHead(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	s.node(2).setStore(s.store.Clone())
	s.mute(2, true)
	s.write(0)
	ahead := s.node(0)
	ping, _ := ahead.ping()
	signed, err := ahead.sign(ping)
	if err != nil {
		t.Fatal(err)
	}
	pong, err := s.node(2).HandleGossip(context.Background(), signed)
	if got := s.node(2).State().Head.Seq; got != 0 {
		t.Fatalf("slot 2 is at seq %d, not behind", got)
	}
	if err != nil || len(pong.Entries) != 0 {
		t.Fatalf("a replica behind the pinger sent %d entries: %v", len(pong.Entries), err)
	}
}

// A pong carries as many of the entries asked for as fit in
// maxGossipEntries, counting each entry's body and signature, so no pong
// grows with the chain; the next ping, from the last entry carried, gets
// the rest. An entry ending exactly at the bound still fits.
func TestPongsAreBounded(t *testing.T) {
	size := func(e cdschain.Entry) int { return len(e.Body) + len(e.Sig) }
	for _, over := range []int{0, 1} {
		s := newSet(t, 1)
		s.bootstrap()
		n := s.node(0)
		from := n.State().Head
		var written []cdschain.Entry
		write := func(e cdschain.Entry) {
			if _, done, err := n.Submit(context.Background(), e); err != nil || !done {
				t.Fatalf("write: done=%v %v", done, err)
			}
			written = append(written, e)
		}
		total := 0
		for range 3 {
			write(s.routes(n.State().Head, 900<<10))
			total += size(written[len(written)-1])
		}
		write(s.routesOfSize(n.State().Head, maxGossipEntries+over-total))
		write(s.routes(n.State().Head, 1))
		var got []cdschain.Entry
		for len(got) < len(written) {
			ping, err := n.sign(Note{Cluster: "lane", Slot: 0, Head: from, From: from.Seq + 1})
			if err != nil {
				t.Fatal(err)
			}
			pong, err := n.HandleGossip(context.Background(), ping)
			if err != nil {
				t.Fatal(err)
			}
			carried, next := 0, len(got)+len(pong.Entries)
			for _, e := range pong.Entries {
				carried += size(e)
			}
			if len(pong.Entries) == 0 || carried > maxGossipEntries || next < len(written) && carried+size(written[next]) <= maxGossipEntries {
				t.Fatalf("pong after seq %d carries %d entries, %d bytes; at most %d fit", from.Seq, len(pong.Entries), carried, maxGossipEntries)
			}
			got = append(got, pong.Entries...)
			from = cdschain.Head{Seq: from.Seq + uint64(len(pong.Entries)), Hash: got[len(got)-1].Hash()}
		}
		for i, e := range got {
			if e.Hash() != written[i].Hash() {
				t.Fatalf("pong entry %d is not the entry at seq %d", i, i+1)
			}
		}
	}
}

// A ping claiming a slot outside the endpoints is refused.
func TestPingFromNoSlotIsRefused(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	n := s.node(0)
	for _, slot := range []int{-1, 1} {
		g, err := n.sign(Note{Cluster: "lane", Slot: slot})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := n.HandleGossip(context.Background(), g); !errors.Is(err, ErrInvalid) {
			t.Errorf("ping from slot %d: %v", slot, err)
		}
	}
}

// A replica level with the pinger answers without reading its store, so a
// slow store costs it no freshness with its peers.
func TestSlowStoreDelaysNoPongAtTheSameHead(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	s.node(1).setStore(&hangingStore{Store: s.store, entered: entered, release: release})
	ping, _ := s.node(0).ping()
	signed, err := s.node(0).sign(ping)
	if err != nil {
		t.Fatal(err)
	}
	answered := make(chan error, 1)
	go func() {
		_, err := s.node(1).HandleGossip(context.Background(), signed)
		answered <- err
	}()
	select {
	case err := <-answered:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * T):
		t.Fatal("the pong waited for the store read")
	}
}

// A replica told its slot, slot 0 too, never asks the endpoints for it: it
// goes on to read its store even when no endpoint answers with its key.
func TestToldSlotAsksNoEndpoint(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	mesh, err := issuer.NewMeshCA("c8s-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(Config{Cluster: "lane", Endpoints: endpoints(1), Self: 0, Gossip: T, PeerTimeout: T, StoreTimeout: time.Second,
		Mesh: mesh, Peer: &http.Client{Transport: s.transport(nil, nil)}}, s.store)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go r.Run(ctx)
	s.waitFor("the replica to find the store's chain", func() bool {
		p, err := r.Pending(true)
		return err == nil && p == nil
	})
}

// givingSet is a set whose slot 2 is a fresh pending instance and whose
// other replicas run no rounds, so only the test hands it the keys.
func givingSet(t *testing.T) (*set, *node) {
	return givingSetWith(t, buildA, buildA)
}

func givingSetWith(t *testing.T, giver string, accepted ...string) (*set, *node) {
	s := newSet(t, 3, giver, buildA, buildA)
	s.bootstrap(accepted...)
	for slot := range 2 {
		s.node(slot).cancel()
	}
	return s, s.boot(2, buildA)
}

// One handoff writes the joiner's member entry and hands it the keys.
func TestOneHandoffWritesTheMemberAndHandsOver(t *testing.T) {
	t.Parallel()
	s, joiner := givingSet(t)
	s.node(0).handoff(context.Background(), 2)
	if st := joiner.State(); st == nil || st.Members[2] != joiner.memberPEM {
		t.Fatal("the joiner holds no chain naming it after one handoff")
	}
}

// A handoff the joiner does not take is an error, not a key handoff done.
func TestHandoffTheJoinerRefusesFails(t *testing.T) {
	t.Parallel()
	s, joiner := givingSet(t)
	s.mu.Lock()
	s.onAttested = func(req *http.Request) {
		if req.URL.Path == HandoffPath {
			req.Body = io.NopCloser(strings.NewReader("{"))
		}
	}
	s.mu.Unlock()
	giver := s.node(0)
	// As handoff does, so a round's pending pong starts no second one.
	giver.mu.Lock()
	giver.handing[2] = true
	giver.mu.Unlock()
	if err := giver.give(context.Background(), 2, giver.State()); err == nil || joiner.State() != nil {
		t.Fatalf("a refused handoff: %v", err)
	}
}

// A joiner holds a handed chain to Writers after every entry: it refuses one
// that passed through a refused operator key, though a later entry removed
// the key, and stays pending. The control differs only in the key refused.
func TestJoinerRefusesAChainThroughARefusedOperatorKey(t *testing.T) {
	for _, refused := range []bool{true, false} {
		s := newSet(t, 3)
		s.bootstrap()
		giver, passing, forbidden := s.node(0), newKey(t), newKey(t)
		if refused {
			forbidden = passing
		}
		pem, _ := cdschain.PublicKeyPEM(&passing.PublicKey)
		head := giver.State().Head
		add := operatorKeys(t, s.operator, head.Hash, head.Seq+1, s.opPEM+pem)
		for _, e := range []cdschain.Entry{add, operatorKeys(t, passing, add.Hash(), head.Seq+2, s.opPEM)} {
			if _, done, err := giver.Submit(context.Background(), e); err != nil || !done {
				t.Fatalf("the set did not take an operator-keys entry: done=%v %v", done, err)
			}
		}
		s.waitFor("slot 1 to hold both entries", func() bool { return s.node(1).State().Head == giver.State().Head })
		// Only the test hands over: once a giver's bootstrap handoff has
		// ended, slot 2 stays marked as being handed to, so no round's
		// pending pong starts another handoff.
		for slot := range 2 {
			n := s.node(slot)
			s.waitFor("the bootstrap handoff to slot 2 to end", func() bool {
				n.mu.Lock()
				defer n.mu.Unlock()
				idle := !n.handing[2]
				n.handing[2] = true
				return idle
			})
			n.cancel()
		}
		joiner := s.boot(2, buildA)
		joiner.cfg.Writers = refusing(forbidden)
		err := giver.give(context.Background(), 2, giver.State())
		pending, _ := joiner.Pending(false)
		var status *operatorauth.StatusError
		want := fmt.Sprintf("after entry %d: a forbidden writer", head.Seq+1)
		switch {
		case !refused && (err != nil || pending != nil):
			t.Errorf("negative control: %v, pending=%v", err, pending != nil)
		case refused && (!errors.As(err, &status) || status.Status != http.StatusUnprocessableEntity || !strings.Contains(status.Body, want)):
			t.Errorf("the joiner did not refuse the handed chain at the entry that adds the key: %v", err)
		case refused && pending == nil:
			t.Error("the refused handoff did not leave the joiner pending")
		}
	}
}

// Every replica of a set issues under the CA its genesis names: a joiner
// opens the handed key and adopts it.
func TestJoinersIssueUnderTheSetsCA(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	for slot := range 3 {
		n := s.node(slot)
		if !n.State().CAKey.Equal(n.cfg.Mesh.Current().CA.Key.Public()) {
			t.Errorf("slot %d issues under its own CA, not the set's", slot)
		}
	}
}

// A joiner with no store credential takes the one the handoff carries, so
// it reaches the store and can hand it on; one with a store keeps its own.
// A credential that is no store kubeconfig is refused.
func TestJoinerTakesTheHandedStoreCredential(t *testing.T) {
	cred := storeCredential(t)
	for _, own := range []bool{false, true} {
		s, joiner := givingSet(t)
		giver := s.node(0)
		giver.mu.Lock()
		giver.credential = cred
		giver.mu.Unlock()
		if !own {
			joiner.setStore(nil)
		}
		giver.handoff(context.Background(), 2)
		joiner.mu.Lock()
		store, held := joiner.store, joiner.credential
		joiner.mu.Unlock()
		switch {
		case joiner.State() == nil:
			t.Fatal("no handoff")
		case own && store != Store(s.store):
			t.Error("a joiner with its own store took the handed one")
		case !own && !bytes.Equal(held, cred):
			t.Error("a joiner with no store did not take the handed credential")
		}
	}
	s := newSet(t, 1)
	if err := s.node(0).SetCredential([]byte("not: a kubeconfig")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a credential that is no kubeconfig: %v", err)
	}
}

// Call takes every 2xx answer and refuses any other with its status.
func TestCallTakesEvery2xx(t *testing.T) {
	t.Parallel()
	for status, ok := range map[int]bool{200: true, 299: true, 300: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"seq":7}`))
		}))
		var out map[string]int
		err := Call(context.Background(), srv.Client(), http.MethodGet, srv.URL, nil, &out)
		srv.Close()
		var refused *operatorauth.StatusError
		switch {
		case ok && (err != nil || out["seq"] != 7):
			t.Errorf("status %d: %v %v", status, out, err)
		case !ok && (!errors.As(err, &refused) || refused.Status != status):
			t.Errorf("status %d: %v", status, err)
		}
	}
}

// routes is a routes entry after head whose manifest is size bytes.
func (s *set) routes(after cdschain.Head, size int) cdschain.Entry {
	payload, _ := json.Marshal(cdschain.Routes{Manifest: bytes.Repeat([]byte{'r'}, size)})
	return s.sign(cdschain.Body{Cluster: "lane", Seq: after.Seq + 1, Prev: after.Hash, Type: cdschain.TypeRoutes, Payload: payload})
}

// routesOfSize is a routes entry after head whose body and signature are
// size bytes together.
func (s *set) routesOfSize(after cdschain.Head, size int) cdschain.Entry {
	s.t.Helper()
	manifest, pad := bytes.Repeat([]byte{'r'}, (size-512)*3/4), 0
	for range 100 {
		payload, _ := json.Marshal(cdschain.Routes{Manifest: manifest, Token: strings.Repeat("t", pad)})
		e := s.sign(cdschain.Body{Cluster: "lane", Seq: after.Seq + 1, Prev: after.Hash, Type: cdschain.TypeRoutes, Payload: payload})
		d := size - len(e.Body) - len(e.Sig)
		if d == 0 {
			return e
		}
		if pad += d; pad < 0 {
			break
		}
	}
	s.t.Fatalf("no routes entry of %d bytes", size)
	return cdschain.Entry{}
}

// storeCredential is a store kubeconfig naming an API server that refuses.
func storeCredential(t *testing.T) []byte {
	mesh, err := issuer.NewMeshCA("c8s-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := mesh.Current().CA.PEM()
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Appendf(nil, `apiVersion: v1
kind: Config
clusters:
- name: store
  cluster:
    server: https://127.0.0.1:1
    certificate-authority-data: %s
users:
- name: ta
  user:
    token: t
contexts:
- name: ta
  context:
    cluster: store
    user: ta
current-context: ta
`, base64.StdEncoding.EncodeToString(certPEM))
}

// A giver that heard a member above the store head it read hands nothing
// over: the store may withhold the entry that evicted the joiner's build.
func TestNoHandoffBelowAGossipedHead(t *testing.T) {
	t.Parallel()
	s, joiner := givingSet(t)
	giver := s.node(0)
	// As handoff does, so a round's pending pong starts no handoff here.
	giver.mu.Lock()
	giver.handing[2] = true
	giver.mu.Unlock()
	// The joiner's member entry is already written, so no write of the
	// giver's own refuses first.
	p, err := joiner.Pending(false)
	if err != nil || p == nil {
		t.Fatalf("the joiner is not pending: %v", err)
	}
	if err := giver.writeMember(context.Background(), 2, p.Member, giver.State().Accepted); err != nil {
		t.Fatal(err)
	}
	giver.mu.Lock()
	giver.heard[1] = heard{key: giver.state.Members[1], at: time.Now(), seq: giver.state.Head.Seq + 2}
	giver.mu.Unlock()
	if err := giver.give(context.Background(), 2, giver.State()); err == nil || joiner.State() != nil {
		t.Fatalf("a handoff below a gossiped head: %v", err)
	}
	giver.mu.Lock()
	delete(giver.heard, 1)
	giver.mu.Unlock()
	if err := giver.give(context.Background(), 2, giver.State()); err != nil || joiner.State() == nil {
		t.Fatalf("negative control: %v", err)
	}
}

// A held body is made only once the connection's handshake is done, and one
// refused then never reaches the peer.
func TestHeldBodyLeavesAfterTheHandshakeOnlyIfReleased(t *testing.T) {
	for _, transport := range []string{"standard", "attested"} {
		t.Run(transport, func(t *testing.T) {
			refused := errors.New("refused")
			for _, release := range []error{nil, refused} {
				var mu sync.Mutex
				var took []string
				srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
					if data, err := io.ReadAll(req.Body); err == nil || len(data) != 0 {
						mu.Lock()
						took = append(took, string(data))
						mu.Unlock()
					}
				}))
				var shook, early atomic.Bool
				client := srv.Client()
				if transport == "attested" {
					client = armtls.HTTPClient(client.Transport.(*http.Transport).TLSClientConfig.Clone())
				}
				client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(tls.ConnectionState) error {
					shook.Store(true)
					return nil
				}
				body := &held{make: func() ([]byte, error) {
					if !shook.Load() {
						early.Store(true)
					}
					return []byte(`{"keys":1}`), release
				}}
				err := send(context.Background(), client, http.MethodPost, srv.URL, body, nil, maxAnswer)
				client.CloseIdleConnections()
				srv.Close()
				mu.Lock()
				switch {
				case early.Load():
					t.Fatal("the body was made before the handshake was done")
				case release == nil && (err != nil || len(took) != 1 || took[0] != `{"keys":1}`):
					t.Fatalf("a body that was made: %v, the peer took %q", err, took)
				case release != nil && (!errors.Is(err, refused) || len(took) != 0):
					t.Fatalf("a refused body: %v, the peer took %q", err, took)
				}
				mu.Unlock()
			}
		})
	}
}

// The keys leave only if they may still leave once the joiner is attested for
// them: the giver reads the store again then. What arrived while the joiner
// was being attested refuses them if it leaves the joiner no member of an
// accepted build, or is a pong above the store's head; another entry is
// handed over with the rest of the chain.
func TestHandoffRechecksOnceTheJoinerIsAttested(t *testing.T) {
	for name, tc := range map[string]struct {
		arrive         func(*set, *node)
		refused, retry bool
	}{
		"a member's pong above the giver's head": {refused: true, arrive: func(_ *set, giver *node) {
			giver.mu.Lock()
			defer giver.mu.Unlock()
			giver.heard[1] = heard{key: giver.state.Members[1], at: time.Now(), seq: giver.state.Head.Seq + 1}
		}},
		"only the giver's build is evicted during attestation": {refused: true, retry: true, arrive: func(s *set, _ *node) {
			s.storeWrite(s.accepted(s.storeHead(), buildA))
		}},
		"an entry on the store alone that evicts the joiner's build": {refused: true, arrive: func(s *set, _ *node) {
			s.storeWrite(s.accepted(s.storeHead(), buildB))
		}},
		"an entry on the store alone that gives the joiner's slot to another key": {refused: true, arrive: func(s *set, _ *node) {
			other, _ := cdschain.PublicKeyPEM(&newKey(s.t).PublicKey)
			payload, _ := json.Marshal(cdschain.Member{Slot: 2, Key: other})
			head := s.storeHead()
			s.storeWrite(s.sign(cdschain.Body{Cluster: "lane", Seq: head.Seq + 1, Prev: head.Hash, Type: cdschain.TypeMember, Payload: payload}))
		}},
		"an entry on the store alone that changes neither": {arrive: func(s *set, _ *node) {
			s.storeWrite(s.entry(s.storeHead(), 1))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s, joiner := givingSetWith(t, buildB, buildA, buildB)
			giver := s.node(0)
			// As handoff does, so a round's pending pong starts no handoff here.
			giver.mu.Lock()
			giver.handing[2] = true
			giver.mu.Unlock()
			var once sync.Once
			var sent bytes.Buffer
			arrived := false
			s.mu.Lock()
			s.onAttested = func(req *http.Request) {
				if req.URL.Path == HandoffPath {
					once.Do(func() {
						tc.arrive(s, giver)
						arrived = true
					})
					req.Body = io.NopCloser(io.TeeReader(req.Body, &sent))
				}
			}
			s.mu.Unlock()
			err := giver.give(context.Background(), 2, giver.State())
			if !arrived {
				t.Fatalf("no handoff call was made: %v", err)
			}
			if tc.refused {
				if err == nil || sent.Len() != 0 || joiner.State() != nil {
					t.Fatalf("%d bytes of the keys left: %v", sent.Len(), err)
				}
				if tc.retry {
					if err := giver.give(t.Context(), 2, giver.State()); err != nil {
						t.Fatal(err)
					}
					if st := joiner.State(); st == nil || st.Head != s.storeHead() || st.Members[2] != joiner.memberPEM {
						t.Fatal("retry did not give the joiner the current chain naming it")
					}
					s.waitServing(2)
				}
				return
			}
			var h Handoff
			if err != nil || json.Unmarshal(sent.Bytes(), &h) != nil {
				t.Fatalf("the keys did not leave: %v", err)
			}
			if head := s.storeHead(); uint64(len(h.Entries)) != head.Seq+1 || h.Entries[head.Seq].Hash() != head.Hash {
				t.Fatalf("the keys left with %d entries, want the chain up to the store's head %d", len(h.Entries), head.Seq)
			}
		})
	}
}
