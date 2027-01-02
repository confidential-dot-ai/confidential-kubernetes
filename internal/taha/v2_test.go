package taha

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

type object = map[string]any

var testRootfs = "sha256:" + strings.Repeat("d", 64)

var testTABuild = object{
	"platform": "tdx",
	"boot": object{
		"tdx": object{
			"mrtd":  strings.Repeat("a", 96),
			"rtmr1": strings.Repeat("b", 96),
			"rtmr2": strings.Repeat("c", 96),
		},
	},
	"c8s_rootfs": testRootfs,
	"boot_ref": object{
		"url":    "https://example.com/boot",
		"sha256": "sha256:" + strings.Repeat("e", 64),
	},
	"c8s_ref": object{
		"url":    "https://example.com/c8s",
		"sha256": "sha256:" + strings.Repeat("f", 64),
	},
	"trust_anchor_sha256": "sha256:" + strings.Repeat("0", 64),
}

// v2Fixture is a running version 2 replica of cluster "lane"; operator is its anchor's one operator key.
type v2Fixture struct {
	t        *testing.T
	r        *Replica
	operator *ecdsa.PrivateKey
}

// newV2Fixture runs a version 2 replica over store, with edits applied to its config first.
func newV2Fixture(t *testing.T, store Store, edits ...func(*Config)) v2Fixture {
	operator := newKey(t)
	cfg := v2Config(t, []*ecdsa.PublicKey{&operator.PublicKey})
	for _, edit := range edits {
		edit(&cfg)
	}
	r, err := New(cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go r.Run(ctx)
	return v2Fixture{
		t:        t,
		r:        r,
		operator: operator,
	}
}

func v2Config(t *testing.T, operators []*ecdsa.PublicKey) Config {
	mesh, err := issuer.NewMeshCA("c8s-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return Config{
		Cluster:      "lane",
		Endpoints:    endpoints(1),
		Self:         0,
		Gossip:       T,
		StoreTimeout: time.Second,
		Mesh:         mesh,
		Anchor: &Anchor{
			OperatorKeys: operators,
			ReplicaSlots: 1,
		},
		SelfCheckBuild: func(_ context.Context, b cdschain.TABuild) (bool, error) {
			return b.C8sRootfs == testRootfs, nil
		},
	}
}

// genesisPayload names the fixture's operator, its replica's mesh CA key, testTABuild and one replica slot.
func (f v2Fixture) genesisPayload() object {
	return object{
		"operator_keys": []any{pemOf(&f.operator.PublicKey)},
		"ca_pubkey_pem": pemOf(f.r.cfg.Mesh.Current().CA.Key.Public().(*ecdsa.PublicKey)),
		"accepted_ta":   []any{testTABuild},
		"replica_slots": 1,
	}
}

// founding signs a genesis of cluster with payload, and a roster signed by rosterSigner that gives memberPEMs[i] slot i.
func (f v2Fixture) founding(cluster string, payload object, rosterSigner *ecdsa.PrivateKey, memberPEMs ...string) foundingRequest {
	noPrev := strings.Repeat("0", 64)
	req := foundingRequest{
		Public: f.sign(cdschain.Public, f.operator, object{
			"v":       2,
			"cluster": cluster,
			"seq":     0,
			"prev":    noPrev,
			"type":    "genesis",
			"payload": payload,
		}),
	}
	g, prev := req.Public.Hash(cdschain.Public).String(), noPrev
	for slot, memberPEM := range memberPEMs {
		entry := f.sign(cdschain.Private, rosterSigner, object{
			"v":       2,
			"cluster": cluster,
			"genesis": g,
			"public_head": object{
				"seq":  0,
				"hash": g,
			},
			"seq":  slot,
			"prev": prev,
			"type": "member",
			"payload": object{
				"slot":       slot,
				"pubkey_pem": memberPEM,
			},
		})
		req.Private, prev = append(req.Private, entry), entry.Hash(cdschain.Private).String()
	}
	return req
}

func (f v2Fixture) valid() foundingRequest {
	return f.founding("lane", f.genesisPayload(), f.operator, f.r.memberPEM)
}

func (f v2Fixture) sign(side cdschain.Side, key *ecdsa.PrivateKey, body object) cdschain.Envelope {
	raw, err := jcs.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	e, err := cdschain.SignEnvelope(side, key, raw)
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

// revoke assigns the replica's slot to another member key, as a private member entry would.
func (f v2Fixture) revoke() {
	key := &f.operator.PublicKey
	revocation := cdschain.MemberAssignment{
		Slot:      0,
		PubkeyPEM: pemOf(&newKey(f.t).PublicKey),
	}
	f.r.mu.Lock()
	defer f.r.mu.Unlock()
	members, err := f.r.v2.privatePrefix.Members.Assign(revocation, key, []*ecdsa.PublicKey{key})
	if err != nil {
		f.t.Fatal(err)
	}
	f.r.v2.privatePrefix.Members = members
}

func pemOf(key *ecdsa.PublicKey) string {
	pem, _ := cdschain.PublicKeyPEM(key)
	return pem
}

func serve(h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewReader(mustJSON(body))))
	return rec
}

func mustJSON(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

// postFounding posts req to POST /ha/genesis and returns the answer's status code.
func (f v2Fixture) postFounding(req any) int {
	return serve(f.r.Handler(nil), http.MethodPost, GenesisPath, req).Code
}

// chainPageFrom is the replica's GET /ha/chain page from seq from, and its body.
func (f v2Fixture) chainPageFrom(from string) (publicChain, string) {
	rec := serve(f.r.Handler(nil), http.MethodGet, ChainPath+"?from="+from, nil)
	var page publicChain
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		f.t.Fatal(err)
	}
	return page, rec.Body.String()
}

// anotherChainHead is a head of cluster lane that no fixture's replica wrote.
func anotherChainHead() []byte {
	return mustJSON(storeHead("lane", 0, cdschain.Hash{1}))
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(T / 10) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (f v2Fixture) serving() bool {
	return f.r.Status().Serving == ""
}

func (f v2Fixture) judgedBuilds() int {
	f.r.mu.Lock()
	defer f.r.mu.Unlock()
	return len(f.r.v2.own)
}

func TestV2GenesisHoldsThePair(t *testing.T) {
	f := newV2Fixture(t, NewMemory())
	req := f.valid()
	if err := f.r.found(req); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the replica to serve", f.serving)
	before, head := f.r.Status(), storeHead("lane", 0, req.Public.Hash(cdschain.Public))
	if before.Pending || before.Held == nil || *before.Held != head || before.ChainEntries != 1 {
		t.Fatal("status does not report the public genesis")
	}
	private, memberKey := req.Private[0].Hash(cdschain.Private).String(), strings.Split(f.r.memberPEM, "\n")[1]
	if status := string(mustJSON(before)); strings.Contains(status, private) || strings.Contains(status, memberKey) {
		t.Fatal("the status carries the private head or the member key")
	}
	other, payload := maps.Clone(testTABuild), f.genesisPayload()
	other["c8s_rootfs"] = "sha256:" + strings.Repeat("1", 64)
	payload["accepted_ta"] = []any{other}
	if err := f.r.found(f.founding("lane", payload, f.operator, f.r.memberPEM)); !errors.Is(err, ErrNotPending) || *f.r.Status().Held != head {
		t.Fatal("a second genesis did not refuse or moved the public head")
	}
	f.revoke()
	after := f.r.Status()
	if after.Serving != errCannotServe.Error() {
		t.Fatal("a revoked replica does not refuse")
	}
	before.Serving = after.Serving
	if !bytes.Equal(mustJSON(before), mustJSON(after)) {
		t.Fatal("the status of a revoked replica differs beyond serving")
	}
}

func TestV2GenesisRefusals(t *testing.T) {
	f := newV2Fixture(t, NewMemory())
	other := pemOf(&newKey(t).PublicKey)
	edited := func(field string, value any) object {
		payload := f.genesisPayload()
		payload[field] = value
		return payload
	}
	for name, req := range map[string]foundingRequest{
		"another cluster":                      f.founding("other", f.genesisPayload(), f.operator, f.r.memberPEM),
		"another CA key":                       f.founding("lane", edited("ca_pubkey_pem", other), f.operator, f.r.memberPEM),
		"three replica slots with full roster": f.founding("lane", edited("replica_slots", 3), f.operator, f.r.memberPEM, other, pemOf(&newKey(t).PublicKey)),
		"another operator":                     f.founding("lane", edited("operator_keys", []any{other}), f.operator, f.r.memberPEM),
		"a member-signed roster":               f.founding("lane", f.genesisPayload(), f.r.member, f.r.memberPEM),
		"another member key":                   f.founding("lane", f.genesisPayload(), f.operator, other),
		"no roster":                            f.founding("lane", f.genesisPayload(), f.operator),
	} {
		if err := f.r.found(req); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: the genesis was not refused as invalid", name)
		}
	}
	if !f.r.Status().Pending {
		t.Fatal("a refused genesis left the replica not pending")
	}
}

func TestV2GenesisRefusesOperatorKeysWritersRefuse(t *testing.T) {
	f := newV2Fixture(t, NewMemory(), func(c *Config) {
		c.Writers = func([]*ecdsa.PublicKey) error { return errors.New("a forbidden writer") }
	})
	if err := f.r.found(f.valid()); !errors.Is(err, ErrInvalid) {
		t.Fatal("a genesis of refused operator keys was not refused as invalid")
	}
}

func TestV2NewRefusesAConfigItCannotServe(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"three replica slots":      func(c *Config) { c.Anchor.ReplicaSlots, c.Endpoints = 3, endpoints(3) },
		"two endpoints":            func(c *Config) { c.Endpoints = endpoints(2) },
		"a negative slot":          func(c *Config) { c.Self = -1 },
		"a slot past the endpoint": func(c *Config) { c.Self = 1 },
		"policy input":             func(c *Config) { c.InputConfigMap = "policy" },
		"launch operator keys":     func(c *Config) { c.OperatorKeys = []*ecdsa.PublicKey{&newKey(t).PublicKey} },
		"no own build check":       func(c *Config) { c.SelfCheckBuild = nil },
	} {
		cfg := v2Config(t, nil)
		edit(&cfg)
		if _, err := New(cfg, nil); err == nil {
			t.Fatalf("New accepted a version 2 replica with %s", name)
		}
	}
}

func TestV2ServesNoVersion1Route(t *testing.T) {
	h := newV2Fixture(t, NewMemory()).r.Handler(nil)
	for _, route := range []string{
		"GET " + JoinPath,
		"POST " + HandoffPath,
		"POST " + GossipPath,
		"POST " + EntriesPath,
		"GET " + CAEvidencePath,
		"POST " + ResolvePath,
		"POST " + StoreCredentialPath,
	} {
		method, path, _ := strings.Cut(route, " ")
		if code := serve(h, method, path, nil).Code; code != http.StatusNotFound {
			t.Fatalf("%s answered %d", route, code)
		}
	}
}

func TestV2TakesAGenesisOverHTTP(t *testing.T) {
	f := newV2Fixture(t, NewMemory())
	var pending Pending
	rec := serve(f.r.Handler(nil), http.MethodGet, GenesisPath, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &pending); err != nil || pending.Cluster != "lane" || pending.Member != f.r.memberPEM {
		t.Fatal("GET genesis on a pending replica does not name its cluster and member key")
	}
	req := f.valid()
	if code := f.postFounding(req); code != http.StatusNoContent {
		t.Fatalf("genesis answered %d", code)
	}
	if code := serve(f.r.Handler(nil), http.MethodGet, GenesisPath, nil).Code; code != http.StatusConflict {
		t.Fatalf("GET genesis on a founded replica answered %d", code)
	}
	again := serve(f.r.Handler(nil), http.MethodPost, GenesisPath, f.valid())
	if again.Code != http.StatusConflict || strings.Contains(again.Body.String(), req.Private[0].Hash(cdschain.Private).String()) {
		t.Fatalf("a second genesis answered %d or quoted the private head", again.Code)
	}
}

func TestV2GenesisRefusesTheOtherVersion(t *testing.T) {
	f := newV2Fixture(t, NewMemory())
	entry := cdschain.Entry{
		Body: []byte("{}"),
		Sig:  "c2ln",
	}
	v1 := serve(f.r.Handler(nil), http.MethodPost, GenesisPath, entry)
	if v1.Code != http.StatusBadRequest || strings.Contains(v1.Body.String(), "body") {
		t.Fatalf("a version 1 entry answered %d or quoted its field", v1.Code)
	}
	if code := serve(newSet(t, 1).node(0).handler, http.MethodPost, GenesisPath, f.valid()).Code; code != http.StatusBadRequest {
		t.Fatalf("a version 1 replica answered a version 2 genesis with %d", code)
	}
}

func TestV2ServesPagesOfThePublicChain(t *testing.T) {
	f := newV2Fixture(t, NewMemory())
	req := f.valid()
	f.postFounding(req)
	head := storeHead("lane", 0, req.Public.Hash(cdschain.Public))
	page, body := f.chainPageFrom("0")
	if len(page.Entries) != 1 || page.Entries[0].Hash(cdschain.Public) != req.Public.Hash(cdschain.Public) || page.Head != head {
		t.Fatal("the chain page is not the public genesis alone")
	}
	if strings.Contains(body, req.Private[0].Hash(cdschain.Private).String()) || strings.Contains(body, strings.Split(f.r.memberPEM, "\n")[1]) {
		t.Fatal("the chain page carries the private head or the member key")
	}
	if page, _ := f.chainPageFrom("1"); len(page.Entries) != 0 || page.Head != head {
		t.Fatal("the chain page past the head is not empty")
	}
	if code := serve(f.r.Handler(nil), http.MethodGet, ChainPath+"?from=x", nil).Code; code != http.StatusBadRequest {
		t.Fatalf("a chain page from no seq answered %d", code)
	}
}

func TestV2RestartedInstanceIsNoGenesis(t *testing.T) {
	ctx := context.Background()
	for name, seed := range map[string]func(Store) error{
		"a public head":  func(st Store) error { return st.CASHead(ctx, nil, anotherChainHead()) },
		"a private head": func(st Store) error { return st.CASPrivateHead(ctx, nil, anotherChainHead()) },
	} {
		store := NewMemory()
		if err := seed(store); err != nil {
			t.Fatal(err)
		}
		f := newV2Fixture(t, store)
		waitUntil(t, "the replica to find "+name, func() bool { return !f.r.Status().Pending })
		if code := f.postFounding(f.valid()); code != http.StatusConflict {
			t.Fatalf("%s: a restarted instance answered a genesis with %d", name, code)
		}
		if code := serve(f.r.Handler(nil), http.MethodGet, ChainPath+"?from=0", nil).Code; code != http.StatusServiceUnavailable {
			t.Fatalf("%s: a restarted instance answered the chain with %d", name, code)
		}
	}
}

// Bump with pkg/cdschain/testdata/founding.json: copy foundingVectorsSHA256 from pkg/cdschain/private_roster_test.go.
const foundingVectorsSHA256 = "ae029d08233b84e1b8e2e11048ab97bb621b9fe41015d4793d833dbb31149937"

// continuityLost is the founding.json continuity of a restarted Trust Authority.
const continuityLost = "continuity_lost"

// foundingVectorCases differ from found-1 in the anchor's replica slots, the first CA or continuity; a store head
// stands in for lost continuity.
// DEVIATION: empty-untrusted-store is left out and restart-cannot-refound runs on a store head: this replica keeps no
// continuity outside the store.
var foundingVectorCases = []string{
	"found-1",
	"slot-count-mismatch",
	"wrong-ca",
	"restart-cannot-refound",
}

type foundingVector struct {
	Name  string `json:"name"`
	Input struct {
		Continuity string `json:"continuity"`
		FirstCA    struct {
			PubkeyPEM string `json:"pubkey_pem"`
		} `json:"first_ca"`
		Genesis struct {
			Body struct {
				Payload struct {
					CAPubkeyPEM  string `json:"ca_pubkey_pem"`
					ReplicaSlots int    `json:"replica_slots"`
				} `json:"payload"`
			} `json:"body"`
		} `json:"genesis"`
	} `json:"input"`
	Expected struct {
		Accepted bool `json:"accepted"`
	} `json:"expected"`
}

func foundingVectors(t *testing.T) []foundingVector {
	data, err := os.ReadFile("../../pkg/cdschain/testdata/founding.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != foundingVectorsSHA256 {
		t.Fatal("founding.json is not the pinned copy")
	}
	var vectors struct {
		Cases []foundingVector `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal("founding.json does not decode")
	}
	return vectors.Cases
}

// foundingStore is an empty store, or one that holds another chain's head when tc's continuity is lost.
func foundingStore(t *testing.T, tc foundingVector) Store {
	store := NewMemory()
	if tc.Input.Continuity == continuityLost {
		if err := store.CASHead(context.Background(), nil, anotherChainHead()); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func TestV2FoundingVectorsOfOneReplica(t *testing.T) {
	ran := 0
	for _, tc := range foundingVectors(t) {
		if !slices.Contains(foundingVectorCases, tc.Name) {
			continue
		}
		ran++
		f := newV2Fixture(t, foundingStore(t, tc))
		if tc.Input.Continuity == continuityLost {
			waitUntil(t, "the replica to find the store head", func() bool { return !f.r.Status().Pending })
		}
		payload := f.genesisPayload()
		payload["replica_slots"] = tc.Input.Genesis.Body.Payload.ReplicaSlots
		if tc.Input.Genesis.Body.Payload.CAPubkeyPEM != tc.Input.FirstCA.PubkeyPEM {
			payload["ca_pubkey_pem"] = pemOf(&newKey(t).PublicKey)
		}
		if accepted := f.postFounding(f.founding("lane", payload, f.operator, f.r.memberPEM)) == http.StatusNoContent; accepted != tc.Expected.Accepted {
			t.Fatalf("%s: accepted = %t, want %t", tc.Name, accepted, tc.Expected.Accepted)
		}
	}
	if ran != len(foundingVectorCases) {
		t.Fatalf("ran %d founding cases, want %d", ran, len(foundingVectorCases))
	}
}

// swapOrderStore refuses a head swap that names an entry it does not hold and records each swap that applies. With
// inDoubt, the first public swap applies and then fails. With readErr, every public head read fails.
type swapOrderStore struct {
	*Memory
	mu      sync.Mutex
	swaps   []string
	inDoubt bool
	readErr error
}

func (s *swapOrderStore) GetHead(ctx context.Context) ([]byte, error) {
	if s.readErr != nil {
		return nil, s.readErr
	}
	return s.Memory.GetHead(ctx)
}

func (s *swapOrderStore) CASHead(ctx context.Context, old, next []byte) error {
	if !s.holdsEntryOf(ctx, next) {
		return errors.New("the head names an entry the store does not hold")
	}
	if err := s.Memory.CASHead(ctx, old, next); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.swaps = append(s.swaps, "public")
	if s.inDoubt {
		s.inDoubt = false
		return errors.New("connection reset")
	}
	return nil
}

func (s *swapOrderStore) CASPrivateHead(ctx context.Context, old, next []byte) error {
	if !s.holdsEntryOf(ctx, next) {
		return errors.New("the head names an entry the store does not hold")
	}
	if err := s.Memory.CASPrivateHead(ctx, old, next); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.swaps = append(s.swaps, "private")
	return nil
}

func (s *swapOrderStore) holdsEntryOf(ctx context.Context, head []byte) bool {
	var h cdschain.Head
	if json.Unmarshal(head, &h) != nil {
		return false
	}
	entry, _ := s.GetEntry(ctx, h.Hash)
	return entry != nil
}

func (s *swapOrderStore) writtenInOrder() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Equal(s.swaps, []string{"public", "private"})
}

func TestV2WritesItsStoreForwardPublicFirst(t *testing.T) {
	store := &swapOrderStore{
		Memory:  NewMemory(),
		inDoubt: true,
	}
	f := newV2Fixture(t, store)
	req := f.valid()
	f.postFounding(req)
	waitUntil(t, "the replica to adopt its in-doubt write and serve", func() bool { return f.serving() && store.writtenInOrder() })
	wiped := &swapOrderStore{
		Memory: NewMemory(),
	}
	f.r.mu.Lock()
	f.r.setStoreLocked(wiped)
	f.r.mu.Unlock()
	waitUntil(t, "the wiped store to be written forward", func() bool { return f.serving() && wiped.writtenInOrder() })
	ctx := context.Background()
	public, _ := wiped.GetHead(ctx)
	private, _ := wiped.GetPrivateHead(ctx)
	if !bytes.Equal(public, mustJSON(storeHead("lane", 0, req.Public.Hash(cdschain.Public)))) || !bytes.Equal(private, mustJSON(storeHead("lane", 0, req.Private[0].Hash(cdschain.Private)))) {
		t.Fatal("the store does not hold the replica's heads")
	}
	publicEntry, _ := wiped.GetEntry(ctx, req.Public.Hash(cdschain.Public))
	privateEntry, _ := wiped.GetEntry(ctx, req.Private[0].Hash(cdschain.Private))
	if !bytes.Equal(publicEntry, mustJSON(req.Public)) || !bytes.Equal(privateEntry, mustJSON(req.Private[0])) {
		t.Fatal("the store does not hold the replica's entries under their hashes")
	}
}

func TestV2StoreFailureKeepsThePrivateChainOutAndNamesNoStoreKey(t *testing.T) {
	store := &swapOrderStore{
		Memory:  NewMemory(),
		readErr: errors.New(`configmaps "cds-lane-head" is forbidden`),
	}
	f := newV2Fixture(t, store)
	f.postFounding(f.valid())
	waitUntil(t, "the store read to fail", func() bool { return f.r.Status().StoreError == errStoreDown.Error() })
	if private, _ := store.GetPrivateHead(context.Background()); private != nil {
		t.Fatal("the private head was written while the public head was unread")
	}
	if strings.Contains(string(mustJSON(f.r.Status())), "cds-lane-head") {
		t.Fatal("the status names a store key")
	}
}

func TestV2RefusesStoreHeadsItDidNotWrite(t *testing.T) {
	store := NewMemory()
	f := newV2Fixture(t, store)
	req := f.valid()
	f.postFounding(req)
	waitUntil(t, "the replica to serve", f.serving)
	ctx := context.Background()
	public, _ := store.GetHead(ctx)
	private, _ := store.GetPrivateHead(ctx)
	canary := cdschain.Hash{0xca, 0x4a}
	for _, tc := range []struct {
		name string
		side cdschain.Side
		head []byte
	}{
		{
			name: "another public entry",
			side: cdschain.Public,
			head: mustJSON(storeHead("lane", 1, canary)),
		},
		{
			name: "a forked public genesis",
			side: cdschain.Public,
			head: mustJSON(storeHead("lane", 0, canary)),
		},
		{
			name: "a version 1 public head",
			side: cdschain.Public,
			head: mustJSON(cdschain.Head{
				V:       1,
				Cluster: "lane",
				Hash:    req.Public.Hash(cdschain.Public),
			}),
		},
		{
			name: "another cluster's public head",
			side: cdschain.Public,
			head: mustJSON(storeHead("other", 0, req.Public.Hash(cdschain.Public))),
		},
		{
			name: "a public head without its seq",
			side: cdschain.Public,
			head: []byte(`{"cluster":"lane","hash":"` + req.Public.Hash(cdschain.Public).String() + `","v":2}`),
		},
		{
			name: "the public head as the private head",
			side: cdschain.Private,
			head: public,
		},
		{
			name: "an empty private head",
			side: cdschain.Private,
			head: []byte{},
		},
		{
			name: "another private entry",
			side: cdschain.Private,
			head: mustJSON(storeHead("lane", 1, canary)),
		},
	} {
		cas, held := store.CASHead, public
		if tc.side == cdschain.Private {
			cas, held = store.CASPrivateHead, private
		}
		if err := cas(ctx, held, tc.head); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, tc.name+" to refuse", func() bool { return f.r.Status().Serving == errForeignHead.Error() })
		status := string(mustJSON(f.r.Status()))
		if strings.Contains(status, canary.String()) || strings.Contains(status, req.Private[0].Hash(cdschain.Private).String()) {
			t.Fatalf("%s: the status carries a private head", tc.name)
		}
		if err := cas(ctx, tc.head, held); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, tc.name+" restored to serve", f.serving)
	}
}

// gatedStore holds every public head read until open is closed.
type gatedStore struct {
	*Memory
	open chan struct{}
}

func (s gatedStore) GetHead(ctx context.Context) ([]byte, error) {
	select {
	case <-s.open:
		return s.Memory.GetHead(ctx)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestV2RefusesAHeadItDidNotWriteFromItsGenesis(t *testing.T) {
	store := gatedStore{
		Memory: NewMemory(),
		open:   make(chan struct{}),
	}
	ctx, foreign := context.Background(), anotherChainHead()
	if err := store.CASHead(ctx, nil, foreign); err != nil {
		t.Fatal(err)
	}
	f := newV2Fixture(t, store)
	if code := f.postFounding(f.valid()); code != http.StatusNoContent {
		t.Fatalf("genesis answered %d", code)
	}
	if s := f.r.Status(); s.Serving == "" || s.StoreError != errStoreUnwritten.Error() {
		t.Fatal("the replica serves, or reads its store as written, before it read its store")
	}
	close(store.open)
	waitUntil(t, "the store head to refuse", func() bool { return f.r.Status().Serving == errForeignHead.Error() })
	if head, _ := store.Memory.GetHead(ctx); !bytes.Equal(head, foreign) {
		t.Fatal("the replica wrote over a head it did not write")
	}
}

func TestV2RefusesWhileItsBuildIsNotAccepted(t *testing.T) {
	f := newV2Fixture(t, NewMemory())
	other, payload := maps.Clone(testTABuild), f.genesisPayload()
	other["c8s_rootfs"] = "sha256:" + strings.Repeat("1", 64)
	payload["accepted_ta"] = []any{other}
	f.postFounding(f.founding("lane", payload, f.operator, f.r.memberPEM))
	waitUntil(t, "the replica to judge its build", func() bool { return f.judgedBuilds() == 1 })
	if s := f.r.Status(); s.Serving != errCannotServe.Error() {
		t.Fatal("a replica whose build is not accepted serves")
	}
	if page, _ := f.chainPageFrom("0"); len(page.Entries) != 1 {
		t.Fatal("a replica whose build is not accepted does not serve its public chain")
	}
}

func TestV2RefusesWhileItCannotCheckItsBuild(t *testing.T) {
	var checks atomic.Int32
	f := newV2Fixture(t, NewMemory(), func(c *Config) {
		c.SelfCheckBuild = func(context.Context, cdschain.TABuild) (bool, error) {
			checks.Add(1)
			return false, errors.New("the attestation is not ready")
		}
	})
	f.postFounding(f.valid())
	waitUntil(t, "a second build check", func() bool { return checks.Load() >= 2 })
	if f.judgedBuilds() != 0 || f.r.Status().Serving != errCannotServe.Error() {
		t.Fatal("a build check that errs judged the build")
	}
}
