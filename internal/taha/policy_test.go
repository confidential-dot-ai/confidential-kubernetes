package taha

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// policyGenesis signs a genesis with policy keys over the pending replicas,
// with each slot's evidence as the replica serves it; edit changes it first.
func (s *set) policyGenesis(edit func(*cdschain.Genesis)) cdschain.Entry {
	s.t.Helper()
	s.policy = newKey(s.t)
	policyPEM, _ := cdschain.PublicKeyPEM(&s.policy.PublicKey)
	g := cdschain.Genesis{
		Endpoints:    endpoints(len(s.nodes)),
		OperatorKeys: s.opPEM,
		Accepted:     []cdschain.Build{{Measurements: buildA, Version: "v1.0.0"}},
		PolicyKeys:   policyPEM,
	}
	for slot := range s.nodes {
		var p *Pending
		s.waitFor(fmt.Sprintf("the genesis evidence of slot %d", slot), func() bool {
			p, _ = s.node(slot).Pending(true)
			return p != nil && p.Evidence != nil
		})
		g.Members = append(g.Members, p.Member)
		g.Evidence = append(g.Evidence, cdschain.Evidence{Slot: slot, Evidence: p.Evidence})
		if slot == 0 {
			g.CAKey = p.CAKey
		}
	}
	if edit != nil {
		edit(&g)
	}
	payload, _ := json.Marshal(g)
	return s.sign(cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
}

// bootstrapPolicy starts the set on a genesis with policy keys and waits
// until every replica serves it.
func (s *set) bootstrapPolicy() {
	s.t.Helper()
	s.genesis = s.policyGenesis(nil)
	if err := s.node(0).Start(Handoff{Entries: []cdschain.Entry{s.genesis}}); err != nil {
		s.t.Fatal(err)
	}
	for slot := range s.nodes {
		s.waitServing(slot)
	}
}

// evidenceOf is test evidence of g's slot, bound to cluster and, with
// withCA, to g's CA key.
func evidenceOf(t *testing.T, g *cdschain.Genesis, build, cluster string, slot int, withCA bool) []byte {
	t.Helper()
	member, err := cdschain.ParseKey(g.Members[slot])
	if err != nil {
		t.Fatal(err)
	}
	var ca any
	if withCA {
		if ca, err = cdschain.ParseKey(g.CAKey); err != nil {
			t.Fatal(err)
		}
	}
	data, err := genesisReportData(cluster, slot, member, ca)
	if err != nil {
		t.Fatal(err)
	}
	return fakeEvidence(measurementOf(build), data)
}

func TestGenesisReportData(t *testing.T) {
	member, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), bytes.Repeat([]byte{2}, 48))
	if err != nil {
		t.Fatal(err)
	}
	memberDER, _ := x509.MarshalPKIXPublicKey(&member.PublicKey)
	caDER, _ := x509.MarshalPKIXPublicKey(&ca.PublicKey)
	m, c := sha256.Sum256(memberDER), sha256.Sum256(caDER)
	for _, tc := range []struct {
		name   string
		ca     any
		c      []byte
		golden string
	}{
		{
			name:   "binds the CA key",
			ca:     &ca.PublicKey,
			c:      c[:],
			golden: goldenWithCA,
		},
		{
			name:   "binds no CA key",
			c:      make([]byte, 32),
			golden: goldenWithoutCA,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := genesisReportData("lane", 2, &member.PublicKey, tc.ca)
			if err != nil {
				t.Fatal(err)
			}
			in := slices.Concat([]byte("c8s-genesis-member/v1\x00\x04lane\x00\x00\x00\x02"), m[:], tc.c)
			want := sha512.Sum384(in)
			if !bytes.Equal(got, want[:]) || hex.EncodeToString(got) != tc.golden {
				t.Fatalf("genesisReportData = %x, want %x (golden %s)", got, want, tc.golden)
			}
		})
	}
}

const (
	goldenWithCA    = "74bd38e494d02e5c20c0c716aac283728913093e911fc11fd9e3ce761467953383efa723bb0a62a5e826b6703514ce16"
	goldenWithoutCA = "e879a947e2282306935ebaffd225cd99399f63308fa2b2d304a21c203188d137b2864f0683b6b72cb732b8d82435893a"
)

// A replica starts a chain with policy keys only on genesis evidence of
// every slot, from an accepted build, binding the genesis's cluster, slot and
// member key, and the CA key in exactly one item.
func TestPolicyGenesisEvidence(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *cdschain.Genesis)
		ok   bool
	}{
		{name: "valid", ok: true},
		{
			name: "an item of another slot",
			edit: func(_ *testing.T, g *cdschain.Genesis) {
				g.Evidence[1].Evidence, g.Evidence[2].Evidence = g.Evidence[2].Evidence, g.Evidence[1].Evidence
			},
		},
		{
			name: "no item binds the CA key",
			edit: func(t *testing.T, g *cdschain.Genesis) {
				g.Evidence[0].Evidence = evidenceOf(t, g, buildA, "lane", 0, false)
			},
		},
		{
			name: "two items bind the CA key",
			edit: func(t *testing.T, g *cdschain.Genesis) {
				g.Evidence[1].Evidence = evidenceOf(t, g, buildA, "lane", 1, true)
			},
		},
		{
			name: "evidence of a build not accepted",
			edit: func(t *testing.T, g *cdschain.Genesis) {
				g.Evidence[2].Evidence = evidenceOf(t, g, buildB, "lane", 2, false)
			},
		},
		{
			name: "evidence for another cluster",
			edit: func(t *testing.T, g *cdschain.Genesis) {
				g.Evidence[2].Evidence = evidenceOf(t, g, buildA, "other", 2, false)
			},
		},
		{
			name: "an item that is no evidence",
			edit: func(_ *testing.T, g *cdschain.Genesis) { g.Evidence[1].Evidence = []byte("evidence") },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSet(t, 3)
			genesis := s.policyGenesis(func(g *cdschain.Genesis) {
				if tc.edit != nil {
					tc.edit(t, g)
				}
			})
			err := s.node(0).Start(Handoff{Entries: []cdschain.Entry{genesis}})
			if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrInvalid)) {
				t.Fatalf("Start = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

func chainHead(t *testing.T, entries []cdschain.Entry) cdschain.Head {
	t.Helper()
	state, err := cdschain.Verify(entries)
	if err != nil {
		t.Fatal(err)
	}
	return state.Head
}

// signedHandoff is what giver hands joiner of a chain with policy keys:
// giver's chain and CA key, signed with signer as the giver of slot from.
func signedHandoff(t *testing.T, giver, joiner *node, signer *ecdsa.PrivateKey, from int) Handoff {
	t.Helper()
	certPEM, keyPEM, err := giver.cfg.Mesh.Current().CA.PEM()
	if err != nil {
		t.Fatal(err)
	}
	h := Handoff{
		Entries: slices.Clone(giver.chain),
		CACert:  certPEM,
		Giver:   from,
	}
	if h.CAKey, err = sealToMember(joiner.memberPEM, "lane", keyPEM); err != nil {
		t.Fatal(err)
	}
	if signer != nil {
		if h.Sig, err = operatorauth.SignDetached(signer, handoffSigned("lane", chainHead(t, h.Entries), h.CAKey)); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// A joiner of a chain with policy keys adopts a CA key only from a handoff
// a member of another slot signed, and learns dropped entries only from
// resolutions a policy key signed.
func TestPolicyHandoff(t *testing.T) {
	resolution := func(t *testing.T, key *ecdsa.PrivateKey, seq uint64, drop cdschain.Hash) SignedResolution {
		sig, err := SignResolution(key, "lane", seq, cdschain.Hash{7}, drop)
		if err != nil {
			t.Fatal(err)
		}
		return SignedResolution{
			Seq:       seq,
			Keep:      cdschain.Hash{7},
			Drop:      drop,
			PolicySig: sig,
		}
	}
	for _, tc := range []struct {
		name    string
		handoff func(t *testing.T, s *set) Handoff
		ok      bool
	}{
		{
			name: "signed by the giver",
			handoff: func(t *testing.T, s *set) Handoff {
				return signedHandoff(t, s.node(0), s.node(1), s.node(0).member, 0)
			},
			ok: true,
		},
		{
			name: "unsigned",
			handoff: func(t *testing.T, s *set) Handoff {
				return signedHandoff(t, s.node(0), s.node(1), nil, 0)
			},
		},
		{
			name: "signed by an operator key",
			handoff: func(t *testing.T, s *set) Handoff {
				return signedHandoff(t, s.node(0), s.node(1), s.operator, 0)
			},
		},
		{
			name: "signed at another head",
			handoff: func(t *testing.T, s *set) Handoff {
				h := signedHandoff(t, s.node(0), s.node(1), nil, 0)
				var err error
				if h.Sig, err = operatorauth.SignDetached(s.node(0).member, handoffSigned("lane", chainHead(t, h.Entries[:1]), h.CAKey)); err != nil {
					t.Fatal(err)
				}
				return h
			},
		},
		{
			name: "naming a giver slot past the members",
			handoff: func(t *testing.T, s *set) Handoff {
				return signedHandoff(t, s.node(0), s.node(1), s.node(0).member, 3)
			},
		},
		{
			name: "naming a negative giver slot",
			handoff: func(t *testing.T, s *set) Handoff {
				return signedHandoff(t, s.node(0), s.node(1), s.node(0).member, -1)
			},
		},
		{
			name: "signed by the joiner as its own giver",
			handoff: func(t *testing.T, s *set) Handoff {
				return signedHandoff(t, s.node(0), s.node(1), s.node(1).member, 1)
			},
		},
		{
			name: "a CA key the operator generated",
			handoff: func(t *testing.T, s *set) Handoff {
				mesh, err := issuer.NewMeshCA("c8s-test", time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := s.genesis.Decode()
				var g cdschain.Genesis
				if err := json.Unmarshal(b.Payload, &g); err != nil {
					t.Fatal(err)
				}
				g.CAKey, _ = cdschain.PublicKeyPEM(mesh.Current().CA.Key.Public())
				b.Payload, _ = json.Marshal(g)
				genesis := s.sign(b)
				certPEM, keyPEM, _ := mesh.Current().CA.PEM()
				sealed, err := sealToMember(s.node(1).memberPEM, "lane", keyPEM)
				if err != nil {
					t.Fatal(err)
				}
				// The giver signs the chain it hands; the genesis evidence binds another CA key.
				sig, err := operatorauth.SignDetached(s.node(0).member, handoffSigned("lane", chainHead(t, []cdschain.Entry{genesis}), sealed))
				if err != nil {
					t.Fatal(err)
				}
				return Handoff{Entries: []cdschain.Entry{genesis}, CACert: certPEM, CAKey: sealed, Sig: sig}
			},
		},
		{
			name: "with a signed resolution",
			handoff: func(t *testing.T, s *set) Handoff {
				h := signedHandoff(t, s.node(0), s.node(1), s.node(0).member, 0)
				h.Resolutions = []SignedResolution{resolution(t, s.policy, 1, cdschain.Hash{8})}
				h.Dropped = map[cdschain.Hash]uint64{{9}: 1}
				return h
			},
			ok: true,
		},
		{
			name: "with a signed resolution of the seq after the handed head",
			handoff: func(t *testing.T, s *set) Handoff {
				h := signedHandoff(t, s.node(0), s.node(1), s.node(0).member, 0)
				h.Resolutions = []SignedResolution{resolution(t, s.policy, uint64(len(h.Entries)), cdschain.Hash{8})}
				return h
			},
			ok: true,
		},
		{
			name: "with a resolution an operator key signed",
			handoff: func(t *testing.T, s *set) Handoff {
				h := signedHandoff(t, s.node(0), s.node(1), s.node(0).member, 0)
				h.Resolutions = []SignedResolution{resolution(t, s.operator, 1, cdschain.Hash{8})}
				return h
			},
		},
		{
			name: "with a resolution dropping an entry the chain holds",
			handoff: func(t *testing.T, s *set) Handoff {
				h := signedHandoff(t, s.node(0), s.node(1), s.node(0).member, 0)
				h.Resolutions = []SignedResolution{resolution(t, s.policy, 1, h.Entries[1].Hash())}
				return h
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSet(t, 3)
			s.genesis = s.policyGenesis(nil)
			// Slot 0 holds the chain but reaches no joiner on its own.
			s.mute(0, true)
			if err := s.node(0).Start(Handoff{Entries: []cdschain.Entry{s.genesis}}); err != nil {
				t.Fatal(err)
			}
			s.storeWrite(s.entry(s.node(0).State().Head, 1))
			s.waitFor("slot 0 to adopt the store's entry", func() bool { return s.node(0).State().Head.Seq == 1 })
			h := tc.handoff(t, s)
			err := s.node(1).Start(h)
			if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrInvalid)) {
				t.Fatalf("Start = %v, want ok %v", err, tc.ok)
			}
			if !tc.ok {
				return
			}
			n := s.node(1)
			n.mu.Lock()
			defer n.mu.Unlock()
			for _, res := range h.Resolutions {
				if _, ok := n.dropped[res.Drop]; !ok {
					t.Errorf("the joiner did not drop %s", res.Drop)
				}
			}
			if _, ok := n.dropped[cdschain.Hash{9}]; ok {
				t.Error("the joiner dropped an entry no signed resolution names")
			}
			if !slices.Equal(n.resolutions, h.Resolutions) {
				t.Errorf("the joiner keeps resolutions %+v, want %+v to hand on", n.resolutions, h.Resolutions)
			}
		})
	}
}

// A lone giver of a chain with policy keys hands the CA key to no joiner its
// own member entry names until a majority confirmed that entry: a retry does
// not skip the check because the entry is already in its chain.
func TestPolicyLoneGiverHandsNoKeys(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrapPolicy()
	var joins atomic.Int32
	s.mu.Lock()
	s.onAttested = func(req *http.Request) {
		if req.Method == http.MethodGet && req.URL.Path == JoinPath {
			joins.Add(1)
		}
	}
	s.mu.Unlock()
	s.fault(2, true, 0)
	s.mute(2, true)
	joiner := s.boot(1, buildA)
	s.waitFor("two handoff attempts", func() bool { return joins.Load() >= 2 })
	time.Sleep(2 * T)
	if joiner.State() != nil {
		t.Fatal("a lone giver handed the keys to a joiner no majority confirmed")
	}
	s.fault(2, false, 0)
	s.mute(2, false)
	s.waitServing(1)
}

// fork leaves slot 2 halted on two operator entries after base: drop, which
// it holds, and keep, which slots 0 and 1 hold and answered done.
func (s *set) fork() (base cdschain.Head, keep, drop cdschain.Entry) {
	s.t.Helper()
	s.node(2).setStore(s.store.Clone())
	base = s.node(0).State().Head
	keep, drop = s.entry(base, 1), s.entry(base, 2)
	s.fault(2, true, 0)
	_, _, _ = s.node(2).commit(context.Background(), fixed(drop), false)
	if h := s.node(2).State().Head; h.Hash != drop.Hash() {
		s.t.Fatalf("slot 2 holds head %+v, not the dropped entry", h)
	}
	if _, done, err := s.node(0).commit(context.Background(), fixed(keep), false); err != nil || !done {
		s.t.Fatalf("the kept entry is not done: %v %v", done, err)
	}
	s.node(2).setStore(s.store)
	s.fault(2, false, 0)
	s.waitFor("the dropped side to halt", func() bool { return s.node(2).halted() != nil })
	return base, keep, drop
}

// In a chain with policy keys a replica takes a resolution only under a
// policy key's signature, and only while halted on that very fork.
func TestPolicyResolveNeedsPolicySignature(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrapPolicy()
	base, keep, drop := s.fork()
	seq := base.Seq + 1
	signed := func(key *ecdsa.PrivateKey, keep, drop cdschain.Hash) SignedResolution {
		sig, err := SignResolution(key, "lane", seq, keep, drop)
		if err != nil {
			t.Fatal(err)
		}
		return SignedResolution{
			Seq:       seq,
			Keep:      keep,
			Drop:      drop,
			PolicySig: sig,
		}
	}
	// In order: only the last one settles the fork.
	for _, tc := range []struct {
		name string
		slot int
		res  SignedResolution
		ok   bool
	}{
		{
			name: "unsigned",
			slot: 2,
			res: SignedResolution{
				Seq:  seq,
				Keep: keep.Hash(),
				Drop: drop.Hash(),
			},
		},
		{
			name: "signed by an operator key",
			slot: 2,
			res:  signed(s.operator, keep.Hash(), drop.Hash()),
		},
		{
			name: "signed for another entry",
			slot: 2,
			res:  signed(s.policy, keep.Hash(), cdschain.Hash{9}),
		},
		{
			name: "signed by a policy key",
			slot: 2,
			res:  signed(s.policy, keep.Hash(), drop.Hash()),
			ok:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := s.node(tc.slot).ResolveSigned(tc.res)
			if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrInvalid)) {
				t.Fatalf("ResolveSigned = %v, want ok %v", err, tc.ok)
			}
		})
	}
	// Slots 0 and 1 halt too once they hear slot 2's head.
	for slot := range 2 {
		if s.node(slot).halted() != nil {
			if err := s.node(slot).ResolveSigned(signed(s.policy, keep.Hash(), drop.Hash())); err != nil {
				t.Fatalf("slot %d: %v", slot, err)
			}
		}
	}
	for slot := range 3 {
		s.waitFor(fmt.Sprintf("slot %d to serve the kept entry", slot), func() bool {
			_, err := s.serves(slot)
			n := s.node(slot)
			n.mu.Lock()
			defer n.mu.Unlock()
			return err == nil && n.hashAtLocked(seq) == keep.Hash()
		})
	}
}

// A resolution, even one a policy key signed, cuts no tail of a replica that
// is not halted on a fork: here slot 1, which answered no write done.
func TestPolicyResolveRefusesWithoutFork(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrapPolicy()
	head := s.write(0)
	sig, err := SignResolution(s.policy, "lane", head.Seq, cdschain.Hash{7}, head.Hash)
	if err != nil {
		t.Fatal(err)
	}
	s.waitFor("slot 1 to hold the write", func() bool { return s.node(1).State().Head == head })
	err = s.node(1).ResolveSigned(SignedResolution{
		Seq:       head.Seq,
		Keep:      cdschain.Hash{7},
		Drop:      head.Hash,
		PolicySig: sig,
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("ResolveSigned = %v, want ErrInvalid", err)
	}
	if got := s.node(1).State().Head; got != head {
		t.Fatalf("slot 1 holds %+v, not %+v", got, head)
	}
}

// In a chain with policy keys a nodes entry names only node launch files that
// pin ta.chain to an entry of this chain before it.
func TestPolicyNodesPinThisChain(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrapPolicy()
	nodes := func(pin string) cdschain.Nodes {
		return cdschain.Nodes{Nodes: `{"schema_version":"2","tee":"sev-snp","measurements":[{"name":"n","measurement":"` + strings.Repeat("a1", 48) + `","launch_file":` + strconv.Quote(pin) + `}]}`}
	}
	genesis := "0:" + s.genesis.Hash().String()
	for _, tc := range []struct {
		name string
		pin  string
		ok   bool
	}{
		{
			name: "the genesis",
			pin:  genesis,
			ok:   true,
		},
		{name: "an entry of another chain", pin: "0:" + strings.Repeat("ab", 32)},
		{name: "an entry not written yet", pin: "9:" + s.genesis.Hash().String()},
		{name: "no pin", pin: "worker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := s.node(0)
			payload, _ := json.Marshal(nodes(tc.pin))
			e, err := n.State().SignPolicy(s.policy, cdschain.TypeNodes, payload)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = n.Submit(context.Background(), e)
			if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrInvalid)) {
				t.Fatalf("Submit = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

// The CA key leaves for the genesis member of a slot only while no member
// entry renamed the slot, and otherwise only for the key of the newest
// member entry once a write this giver answered done holds it.
func TestMayHand(t *testing.T) {
	s := newSet(t, 3)
	genesis := s.policyGenesis(nil)
	g, err := genesisOf([]cdschain.Entry{genesis})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := cdschain.PublicKeyPEM(&newKey(t).PublicKey)
	member := func(prev cdschain.Entry, seq uint64, key string) cdschain.Entry {
		payload, _ := json.Marshal(cdschain.Member{Slot: 1, Key: key})
		return s.sign(cdschain.Body{Cluster: "lane", Seq: seq, Prev: prev.Hash(), Type: cdschain.TypeMember, Payload: payload})
	}
	renamed := member(genesis, 1, other)
	payload, _ := json.Marshal(cdschain.Member{Slot: 2, Key: other})
	slot2 := s.sign(cdschain.Body{Cluster: "lane", Seq: 2, Prev: renamed.Hash(), Type: cdschain.TypeMember, Payload: payload})
	back := member(renamed, 2, g.Members[1])
	head := func(e cdschain.Entry, seq uint64) cdschain.Head {
		return cdschain.Head{V: 1, Cluster: "lane", Seq: seq, Hash: e.Hash()}
	}
	for _, tc := range []struct {
		name  string
		chain []cdschain.Entry
		done  []cdschain.Head
		key   string
		want  bool
	}{
		{
			name:  "the genesis member",
			chain: []cdschain.Entry{genesis},
			key:   g.Members[1],
			want:  true,
		},
		{
			name:  "another key",
			chain: []cdschain.Entry{genesis},
			key:   other,
		},
		{
			name:  "a genesis member whose slot was renamed",
			chain: []cdschain.Entry{genesis, renamed},
			done:  []cdschain.Head{head(renamed, 1)},
			key:   g.Members[1],
		},
		{
			name:  "a member entry not done",
			chain: []cdschain.Entry{genesis, renamed},
			key:   other,
		},
		{
			name:  "a member entry done",
			chain: []cdschain.Entry{genesis, renamed},
			done:  []cdschain.Head{head(renamed, 1)},
			key:   other,
			want:  true,
		},
		{
			name:  "a member entry done, under a newer entry of another slot",
			chain: []cdschain.Entry{genesis, renamed, slot2},
			done:  []cdschain.Head{head(renamed, 1)},
			key:   other,
			want:  true,
		},
		{
			name:  "the genesis member named again, not done",
			chain: []cdschain.Entry{genesis, renamed, back},
			done:  []cdschain.Head{head(renamed, 1)},
			key:   g.Members[1],
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Replica{chain: tc.chain, done: tc.done}
			if got := r.mayHandLocked(1, tc.key); got != tc.want {
				t.Fatalf("mayHandLocked = %v, want %v", got, tc.want)
			}
		})
	}
}

// A signed resolution of a seq the replica holds nothing at records the drop
// but clears no halt on another fork.
func TestPolicyResolveKeepsAnotherHalt(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrapPolicy()
	n := s.node(1)
	head := n.State().Head
	n.mu.Lock()
	n.fork = &Fork{Seq: head.Seq, Mine: cdschain.Hash{1}, Theirs: cdschain.Hash{2}}
	n.mu.Unlock()
	seq := head.Seq + 1
	sig, err := SignResolution(s.policy, "lane", seq, cdschain.Hash{7}, cdschain.Hash{8})
	if err != nil {
		t.Fatal(err)
	}
	res := SignedResolution{
		Seq:       seq,
		Keep:      cdschain.Hash{7},
		Drop:      cdschain.Hash{8},
		PolicySig: sig,
	}
	if err := n.ResolveSigned(res); err != nil {
		t.Fatalf("ResolveSigned = %v", err)
	}
	if n.halted() == nil {
		t.Fatal("a resolution of another seq cleared the halt")
	}
}

// A start without a CA key verifies no resolution, so it keeps none to hand on.
func TestPolicyGenesisStartKeepsNoResolutions(t *testing.T) {
	s := newSet(t, 3)
	genesis := s.policyGenesis(nil)
	h := Handoff{
		Entries:     []cdschain.Entry{genesis},
		Resolutions: []SignedResolution{{Seq: 1, Keep: cdschain.Hash{7}, Drop: cdschain.Hash{8}}},
	}
	if err := s.node(0).Start(h); err != nil {
		t.Fatal(err)
	}
	n := s.node(0)
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.resolutions) != 0 || len(n.dropped) != 0 {
		t.Fatalf("the replica keeps resolutions %+v and drops %v", n.resolutions, n.dropped)
	}
}
