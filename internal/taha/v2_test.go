package taha

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

type object = map[string]any

var testTABuild = object{
	"platform": "tdx",
	"boot": object{
		"tdx": object{
			"mrtd":  strings.Repeat("a", 96),
			"rtmr1": strings.Repeat("b", 96),
			"rtmr2": strings.Repeat("c", 96),
		},
	},
	"c8s_rootfs": "sha256:" + strings.Repeat("d", 64),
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

func TestV2GenesisHoldsThePair(t *testing.T) {
	f := newV2Fixture(t, NewMemory())
	req := f.valid()
	if err := f.r.found(req); err != nil {
		t.Fatal(err)
	}
	before, head := f.r.Status(), storeHead("lane", 0, req.Public.Hash(cdschain.Public))
	if before.Pending || before.Held == nil || *before.Held != head || before.ChainEntries != 1 || before.Serving != errStoreUnwritten.Error() {
		t.Fatal("status does not report an unwritten replica at the public genesis")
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
