package cdschain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

func key(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PublicKeyPEM(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k, p
}

// p384PEM is a key a member never has: replicas make P-256 member keys.
func p384PEM(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PublicKeyPEM(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var build = Build{Measurements: testutil.TAPinDocument(strings.Repeat("a1", 48), "schemaVersion: c8s-ta/v1"), Version: "v1.0.0"}

type fixture struct {
	policy, member *ecdsa.PrivateKey
	policyPEM      string
	members        []string
	genesis        Genesis
	state          *State
}

func evidenceFor(slots int) []Evidence {
	items := make([]Evidence, slots)
	for i := range items {
		items[i] = Evidence{Slot: i, Evidence: []byte{byte(i), 0xee}}
	}
	return items
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	f := fixture{}
	f.policy, f.policyPEM = key(t)
	var mPEM string
	f.member, mPEM = key(t)
	_, m1 := key(t)
	_, m2 := key(t)
	_, ca := key(t)
	f.members = []string{mPEM, m1, m2}
	f.genesis = Genesis{
		Endpoints:  []string{"a:1", "b:1", "c:1"},
		Members:    f.members,
		CAKey:      ca,
		Accepted:   []Build{build},
		PolicyKeys: f.policyPEM,
		Evidence:   evidenceFor(3),
	}
	g, err := Sign(f.policy, Body{Cluster: "lane", Type: TypeGenesis, Payload: mustJSON(t, f.genesis)})
	if err != nil {
		t.Fatal(err)
	}
	if f.state, err = VerifyGenesis(g); err != nil {
		t.Fatal(err)
	}
	return f
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestApply is one row per rule an entry must pass; each row must refuse.
func TestApply(t *testing.T) {
	f := newFixture(t)
	_, stranger := key(t)
	strangerKey, _ := key(t)
	unbound := Build{Measurements: `{"schema_version":"2","tee":"sev-snp","measurements":[{"name":"ta","measurement":"` + strings.Repeat("b2", 48) + `"}]}`, Version: "v1.1.0"}
	next := func(typ Type, payload any) Body {
		return Body{Cluster: "lane", Seq: 1, Prev: f.state.Head.Hash, Type: typ, Payload: mustJSON(t, payload)}
	}
	ok := next(TypePolicyKeys, PolicyKeys{Keys: f.policyPEM})
	// The same document twice: as the chain takes it, and with its two
	// fields in the other order. Whitespace would not do: encoding the
	// payload compacts it.
	doc, err := allowlist.ParseJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{"w":{"label":"l","containers":[{"digest":"sha256:` + strings.Repeat("1", 64) + `","command":{"policy":"any"},"args":{"policy":"any"}}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := doc.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	var fields struct {
		Schema    json.RawMessage `json:"schema"`
		Workloads json.RawMessage `json:"workloads"`
	}
	if err := DecodeStrict(canonical, &fields); err != nil {
		t.Fatal(err)
	}
	policy := string(canonical)
	reordered := `{"workloads":` + string(fields.Workloads) + `,"schema":` + string(fields.Schema) + `}`
	if reordered == policy {
		t.Fatal("the reordered policy is the canonical one")
	}
	for _, tc := range []struct {
		name string
		key  *ecdsa.PrivateKey
		body Body
		raw  []byte
	}{
		{"wrong seq", f.policy, func() Body { b := ok; b.Seq = 2; return b }(), nil},
		{"wrong prev", f.policy, func() Body { b := ok; b.Prev = Hash{1}; return b }(), nil},
		{"other cluster", f.policy, func() Body { b := ok; b.Cluster = "other"; return b }(), nil},
		{"not a policy key", strangerKey, ok, nil},
		{"member signs a policy", f.member, next(TypePolicyKeys, PolicyKeys{Keys: f.policyPEM}), nil},
		{"member slot out of range", f.member, next(TypeMember, Member{Slot: 3, Key: stranger}), nil},
		{"member key twice", f.member, next(TypeMember, Member{Slot: 1, Key: f.members[0]}), nil},
		{"member key not P-256", f.member, next(TypeMember, Member{Slot: 1, Key: p384PEM(t)}), nil},
		{"empty accepted set", f.policy, next(TypeAccepted, Accepted{}), nil},
		{"build binds no launch file", f.policy, next(TypeAccepted, Accepted{Accepted: []Build{unbound}}), nil},
		{"build twice", f.policy, next(TypeAccepted, Accepted{Accepted: []Build{build, build}}), nil},
		{"version not semver", f.policy, next(TypeAccepted, Accepted{Accepted: []Build{{Measurements: build.Measurements, Version: "1.0"}}}), nil},
		{"nodes bind no launch", f.policy, next(TypeNodes, Nodes{Nodes: unbound.Measurements}), nil},
		{"nodes name no image", f.policy, next(TypeNodes, Nodes{Nodes: `{"schema_version":"2","tee":"sev-snp","measurements":[]}`}), nil},
		{"nodes not a measurements document", f.policy, next(TypeNodes, Nodes{Nodes: "{}"}), nil},
		{"policy key names a member", f.policy, next(TypeMember, Member{Slot: 1, Key: stranger}), nil},
		{"member writes nodes", f.member, next(TypeNodes, Nodes{Nodes: build.Measurements}), nil},
		{"secret path not canonical", f.policy, next(TypeSecret, Secret{Path: "/app//db", Sealed: &Hash{1}}), nil},
		{"delete of no secret", f.policy, next(TypeSecret, Secret{Path: "/app/db"}), nil},
		{"member writes a secret", f.member, next(TypeSecret, Secret{Path: "/app/db", Sealed: &Hash{1}}), nil},
		{"policy not canonical", f.policy, next(TypePolicy, Policy{Allowlist: json.RawMessage(reordered)}), nil},
		{"member names no slot", f.member, Body{}, []byte(`{"v":1,"cluster":"lane","seq":1,"prev":"` + f.state.Head.Hash.String() + `","type":"member","payload":{"key":` + string(mustJSON(t, stranger)) + `}}`)},
		{"member slot is null", f.member, Body{}, []byte(`{"v":1,"cluster":"lane","seq":1,"prev":"` + f.state.Head.Hash.String() + `","type":"member","payload":{"slot":null,"key":` + string(mustJSON(t, stranger)) + `}}`)},
		{"unknown type", f.policy, next("raise-floor", Accepted{}), nil},
		{"second genesis", f.policy, next(TypeGenesis, f.genesis), nil},
		{"operator-keys entry", f.policy, Body{}, []byte(`{"v":1,"cluster":"lane","seq":1,"prev":"` + f.state.Head.Hash.String() + `","type":"operator-keys","payload":{"keys":` + string(mustJSON(t, f.policyPEM)) + `}}`)},
		{"unknown field", f.policy, Body{}, []byte(`{"v":1,"cluster":"lane","seq":1,"prev":"` + f.state.Head.Hash.String() + `","type":"policy-keys","payload":{"keys":` + string(mustJSON(t, f.policyPEM)) + `},"x":1}`)},
		{"duplicate key", f.policy, Body{}, []byte(`{"v":1,"v":1,"cluster":"lane","seq":1,"prev":"` + f.state.Head.Hash.String() + `","type":"policy-keys","payload":{"keys":` + string(mustJSON(t, f.policyPEM)) + `}}`)},
	} {
		e, err := Sign(tc.key, tc.body)
		if err != nil {
			t.Fatal(err)
		}
		if tc.raw != nil {
			e = signRaw(t, tc.key, tc.raw)
		}
		if _, err := f.state.Apply(e); err == nil {
			t.Errorf("%s: applied", tc.name)
		}
	}
	e, _ := Sign(f.policy, ok)
	if _, err := f.state.Apply(e); err != nil {
		t.Fatalf("negative control: %v", err)
	}
	raw := signRaw(t, f.policy, []byte(`{"v":1,"cluster":"lane","seq":1,"prev":"`+f.state.Head.Hash.String()+`","type":"policy-keys","payload":{"keys":`+string(mustJSON(t, f.policyPEM))+`}}`))
	if _, err := f.state.Apply(raw); err != nil {
		t.Fatalf("negative control (raw): %v", err)
	}
	e, _ = Sign(f.policy, next(TypeNodes, Nodes{Nodes: build.Measurements}))
	if s, err := f.state.Apply(e); err != nil || s.Nodes != build.Measurements {
		t.Fatalf("a nodes entry binding its launch: %v", err)
	}
	e, _ = Sign(f.policy, next(TypePolicy, Policy{Allowlist: json.RawMessage(policy)}))
	if s, err := f.state.Apply(e); err != nil || string(s.Policy) != policy {
		t.Fatalf("the canonical form of the refused policy: %v", err)
	}
	raw = signRaw(t, f.member, []byte(`{"v":1,"cluster":"lane","seq":1,"prev":"`+f.state.Head.Hash.String()+`","type":"member","payload":{"slot":0,"key":`+string(mustJSON(t, stranger))+`}}`))
	if s, err := f.state.Apply(raw); err != nil || s.Members[0] != stranger {
		t.Fatalf("a member entry stating slot 0: %v", err)
	}
	e, _ = Sign(f.member, next(TypeMember, Member{Slot: 1, Key: stranger}))
	if _, err := f.state.Apply(e); err != nil {
		t.Fatalf("a member may name a slot's member: %v", err)
	}
}

// A secret entry names the newest sealed value of its path, a delete removes
// it, and a later entry leaves the states before it as they were.
func TestSecretEntries(t *testing.T) {
	f := newFixture(t)
	s := f.state
	apply := func(p Secret) *State {
		t.Helper()
		e, err := Sign(f.policy, Body{Cluster: "lane", Seq: s.Head.Seq + 1, Prev: s.Head.Hash, Type: TypeSecret, Payload: mustJSON(t, p)})
		if err != nil {
			t.Fatal(err)
		}
		next, err := s.Apply(e)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	s = apply(Secret{Path: "/app/db", Sealed: &Hash{1}})
	first := s
	s = apply(Secret{Path: "/app/db", Sealed: &Hash{2}})
	s = apply(Secret{Path: "/app/key", Sealed: &Hash{3}})
	if s.Secrets["/app/db"] != (Hash{2}) || s.Secrets["/app/key"] != (Hash{3}) || first.Secrets["/app/db"] != (Hash{1}) || len(first.Secrets) != 1 {
		t.Fatalf("secrets %v, before %v", s.Secrets, first.Secrets)
	}
	s = apply(Secret{Path: "/app/db"})
	if _, ok := s.Secrets["/app/db"]; ok || s.Secrets["/app/key"] != (Hash{3}) {
		t.Fatalf("after the delete: %v", s.Secrets)
	}
}

func TestAcceptedBuildsCheckTheirOwnFamily(t *testing.T) {
	register := `"` + strings.Repeat("b2", 48) + `"`
	tdx := func(rtmr1, rtmr2 string) Build {
		return Build{
			Measurements: fmt.Sprintf(`{"schema_version":"2","tee":"tdx","measurements":[{"name":"ta","mrtd":%q,"rtmr":[null,%s,%s,null],"launch_file":"schemaVersion: c8s-ta/v1"}]}`, testutil.TestMeasurement, rtmr1, rtmr2),
			Version:      "v1.1.0",
		}
	}
	missing1, missing2 := tdx("null", register), tdx(register, "null")
	complete := tdx(register, register)
	otherLaunch := Build{
		Measurements: testutil.TAPinDocument(testutil.TestMeasurement, "schemaVersion: c8s-ta/v1\nclusterID: another"),
		Version:      "v1.2.0",
	}
	for _, tc := range []struct {
		name   string
		builds []Build
		want   string
	}{
		{
			name:   "missing RTMR1",
			builds: []Build{missing1},
			want:   "RTMR[1]",
		},
		{
			name:   "missing RTMR2",
			builds: []Build{missing2},
			want:   "RTMR[2]",
		},
		{
			name:   "complete TDX",
			builds: []Build{complete},
		},
		{
			name:   "missing RTMR1 before SNP",
			builds: []Build{missing1, build},
			want:   "RTMR[1]",
		},
		{
			name:   "missing RTMR1 after SNP",
			builds: []Build{build, missing1},
			want:   "RTMR[1]",
		},
		{
			name:   "missing RTMR2 before SNP",
			builds: []Build{missing2, build},
			want:   "RTMR[2]",
		},
		{
			name:   "missing RTMR2 after SNP",
			builds: []Build{build, missing2},
			want:   "RTMR[2]",
		},
		{
			name:   "complete TDX before SNP",
			builds: []Build{complete, build},
			want:   "different TEE families",
		},
		{
			name:   "complete TDX after SNP",
			builds: []Build{build, complete},
			want:   "different TEE families",
		},
		{
			name:   "different launch files",
			builds: []Build{build, otherLaunch},
			want:   "another configuration",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			head, accepted := f.state.Head, slices.Clone(f.state.Accepted)
			for _, typ := range []Type{TypeGenesis, TypeAccepted} {
				t.Run(string(typ), func(t *testing.T) {
					body := Body{Cluster: f.state.Cluster, Type: typ}
					if typ == TypeGenesis {
						g := f.genesis
						g.Accepted = tc.builds
						body.Payload = mustJSON(t, g)
					} else {
						body.Seq, body.Prev = f.state.Head.Seq+1, f.state.Head.Hash
						body.Payload = mustJSON(t, Accepted{Accepted: tc.builds})
					}
					entry, err := Sign(f.policy, body)
					if err != nil {
						t.Fatal(err)
					}
					var state *State
					if typ == TypeGenesis {
						state, err = VerifyGenesis(entry)
					} else {
						state, err = f.state.Apply(entry)
					}
					if tc.want == "" {
						if err != nil {
							t.Fatalf("valid accepted builds refused: %v", err)
						}
					} else if err == nil || !strings.Contains(err.Error(), tc.want) {
						t.Fatalf("error = %v, want %q", err, tc.want)
					}
					if tc.want != "" && (state != nil || f.state.Head != head || !slices.Equal(f.state.Accepted, accepted)) {
						t.Fatal("rejected builds returned a state or changed the prior head or accepted builds")
					}
				})
			}
		})
	}
}

func signRaw(t *testing.T, k *ecdsa.PrivateKey, body []byte) Entry {
	t.Helper()
	sig, err := operatorauth.SignDetached(k, append([]byte(signDomain), body...))
	if err != nil {
		t.Fatal(err)
	}
	return Entry{Body: body, Sig: sig}
}

func TestGenesisRules(t *testing.T) {
	policy, policyPEM := key(t)
	_, m := key(t)
	p384 := p384PEM(t)
	evidence := evidenceFor(1)
	for name, g := range map[string]Genesis{
		"member key not P-256": {Endpoints: []string{"a:1"}, Members: []string{p384}, CAKey: m, Accepted: []Build{build}, PolicyKeys: policyPEM, Evidence: evidence},
		"two endpoints":        {Endpoints: []string{"a:1", "b:1"}, Members: []string{m, m}, CAKey: m, Accepted: []Build{build}, PolicyKeys: policyPEM, Evidence: evidenceFor(2)},
		"members short":        {Endpoints: []string{"a:1"}, CAKey: m, Accepted: []Build{build}, PolicyKeys: policyPEM, Evidence: evidence},
		"no accepted build":    {Endpoints: []string{"a:1"}, Members: []string{m}, CAKey: m, PolicyKeys: policyPEM, Evidence: evidence},
	} {
		e, _ := Sign(policy, Body{Cluster: "lane", Type: TypeGenesis, Payload: mustJSON(t, g)})
		if _, err := VerifyGenesis(e); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	valid := Genesis{Endpoints: []string{"a:1"}, Members: []string{m}, CAKey: m, Accepted: []Build{build}, PolicyKeys: policyPEM, Evidence: evidence}
	other, _ := key(t)
	e, _ := Sign(other, Body{Cluster: "lane", Type: TypeGenesis, Payload: mustJSON(t, valid)})
	if _, err := VerifyGenesis(e); err == nil {
		t.Error("a genesis not signed by its own policy keys verified")
	}
	e, _ = Sign(policy, Body{Cluster: "lane", Type: TypeGenesis, Payload: mustJSON(t, valid)})
	if _, err := VerifyGenesis(e); err != nil {
		t.Errorf("negative control: %v", err)
	}
}

// The hash covers the body only: a second signature names the same entry.
func TestHashIgnoresSignature(t *testing.T) {
	f := newFixture(t)
	b := Body{Cluster: "lane", Seq: 1, Prev: f.state.Head.Hash, Type: TypePolicyKeys, Payload: mustJSON(t, PolicyKeys{Keys: f.policyPEM})}
	e1, _ := Sign(f.policy, b)
	e2, _ := Sign(f.policy, b)
	if e1.Sig == e2.Sig || e1.Hash() != e2.Hash() {
		t.Fatal("re-signing changed the entry's identity, or ECDSA is deterministic")
	}
}
