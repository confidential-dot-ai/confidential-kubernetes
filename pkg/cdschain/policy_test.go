package cdschain

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

type policyFixture struct {
	fixture
	rotated    *ecdsa.PrivateKey
	rotatedPEM string
}

func newPolicyFixture(t *testing.T) policyFixture {
	t.Helper()
	f := policyFixture{fixture: newFixture(t)}
	f.rotated, f.rotatedPEM = key(t)
	return f
}

func canonicalAllowlist(t *testing.T, label string) json.RawMessage {
	t.Helper()
	doc, err := allowlist.ParseJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{"w":{"label":"` + label + `","containers":[{"digest":"sha256:` + strings.Repeat("1", 64) + `","command":{"policy":"any"},"args":{"policy":"any"}}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := doc.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

func (f *policyFixture) apply(t *testing.T, e Entry) {
	t.Helper()
	next, err := f.state.Apply(e)
	if err != nil {
		t.Fatal(err)
	}
	f.state = next
}

func (f *policyFixture) signPolicy(t *testing.T, key *ecdsa.PrivateKey, typ Type, payload any) Entry {
	t.Helper()
	e, err := f.state.SignPolicy(key, typ, mustJSON(t, payload))
	if err != nil {
		t.Fatalf("SignPolicy(%s): %v", typ, err)
	}
	return e
}

func TestPolicyGenesisRules(t *testing.T) {
	policy, policyPEM := key(t)
	_, other := key(t)
	_, m0 := key(t)
	_, m1 := key(t)
	_, m2 := key(t)
	valid := func() Genesis {
		return Genesis{
			Endpoints:  []string{"a:1", "b:1", "c:1"},
			Members:    []string{m0, m1, m2},
			CAKey:      m0,
			Accepted:   []Build{build},
			PolicyKeys: policyPEM,
			Evidence:   evidenceFor(3),
		}
	}
	for _, tc := range []struct {
		name   string
		edit   func(*Genesis)
		raw    func(payload string) string
		body   func(body string) string
		sig    func(sig string) string
		accept bool
	}{
		{
			name:   "valid",
			accept: true,
		},
		{
			name: "P-384 policy key",
			edit: func(g *Genesis) { g.PolicyKeys = p384PEM(t) },
		},
		{
			name: "policy keys and a P-384 key",
			edit: func(g *Genesis) { g.PolicyKeys += p384PEM(t) },
		},
		{
			name: "policy keys not PEM",
			edit: func(g *Genesis) { g.PolicyKeys = "keys" },
		},
		{
			name: "empty policy keys",
			raw: func(p string) string {
				return strings.Replace(p, `"policy_keys":`+string(mustJSON(t, policyPEM)), `"policy_keys":""`, 1)
			},
		},
		{
			name: "no evidence",
			edit: func(g *Genesis) { g.Evidence = nil },
		},
		{
			name: "empty evidence array",
			raw:  func(p string) string { return p[:strings.Index(p, `,"evidence"`)] + `,"evidence":[]}` },
		},
		{
			name: "evidence short",
			edit: func(g *Genesis) { g.Evidence = g.Evidence[:1] },
		},
		{
			name: "evidence slot repeated",
			edit: func(g *Genesis) { g.Evidence[1].Slot = 0 },
		},
		{
			name: "evidence slot out of range",
			edit: func(g *Genesis) { g.Evidence[1].Slot = 3 },
		},
		{
			name: "evidence empty",
			edit: func(g *Genesis) { g.Evidence[1].Evidence = nil },
		},
		{
			name: "evidence names no slot",
			raw:  func(p string) string { return strings.Replace(p, `{"slot":0,`, `{`, 1) },
		},
		{
			name: "no policy keys",
			raw: func(p string) string {
				return strings.Replace(p, `,"policy_keys":`+string(mustJSON(t, policyPEM)), ``, 1)
			},
		},
		{
			name: "operator keys",
			raw: func(p string) string {
				return strings.TrimSuffix(p, "}") + `,"operator_keys":` + string(mustJSON(t, other)) + `}`
			},
		},
		{
			name: "signed by a key outside the policy keys",
			edit: func(g *Genesis) { g.PolicyKeys = other },
		},
		{
			name: "member name in another case",
			raw:  func(p string) string { return strings.Replace(p, `"policy_keys"`, `"Policy_keys"`, 1) },
		},
		{
			name: "build member name in another case",
			raw:  func(p string) string { return strings.Replace(p, `"version":"v1.0.0"`, `"Version":"v1.0.0"`, 1) },
		},
		{
			name: "evidence member name in another case",
			raw:  func(p string) string { return strings.Replace(p, `{"slot":0,`, `{"Slot":0,`, 1) },
		},
		{
			name: "CA key after text",
			edit: func(g *Genesis) { g.CAKey = "mesh CA\n" + g.CAKey },
		},
		{
			name: "CA key beside another block",
			edit: func(g *Genesis) { g.CAKey += "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" },
		},
		{
			name: "CA key after a malformed BEGIN line",
			edit: func(g *Genesis) { g.CAKey = "-----BEGIN junk\n" + g.CAKey },
		},
		{
			name: "body without seq",
			body: func(b string) string { return strings.Replace(b, `"seq":0,`, ``, 1) },
		},
		{
			name: "body without prev",
			body: func(b string) string { return strings.Replace(b, `"prev":"`+Hash{}.String()+`",`, ``, 1) },
		},
		{
			name: "null prev",
			body: func(b string) string { return strings.Replace(b, `"prev":"`+Hash{}.String()+`"`, `"prev":null`, 1) },
		},
		{
			name: "signature after a space",
			sig:  func(s string) string { return " " + s },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := valid()
			if tc.edit != nil {
				tc.edit(&g)
			}
			payload := mustJSON(t, g)
			if tc.raw != nil {
				payload = json.RawMessage(tc.raw(string(payload)))
			}
			e, err := Sign(policy, Body{Cluster: "lane", Type: TypeGenesis, Payload: payload})
			if err != nil {
				t.Fatal(err)
			}
			if tc.body != nil {
				e = signRaw(t, policy, []byte(tc.body(string(e.Body))))
			}
			if tc.sig != nil {
				e.Sig = tc.sig(e.Sig)
			}
			s, err := VerifyGenesis(e)
			if tc.accept != (err == nil) {
				t.Fatalf("VerifyGenesis(%s, sig %q) = %v, want accepted: %t", e.Body, e.Sig, err, tc.accept)
			}
			if tc.accept && (len(s.PolicyKeys) != 1 || len(s.Evidence) != 3 || s.AcceptedBy != (Ref{Hash: e.Hash()})) {
				t.Errorf("VerifyGenesis(%s) = %+v, want one policy key, three evidence items, accepted by the genesis", payload, s)
			}
		})
	}
}

// TestPolicyAuthority is one row per signer rule.
func TestPolicyAuthority(t *testing.T) {
	f := newPolicyFixture(t)
	_, stranger := key(t)
	stamp := func(typ Type, payload any) Body {
		return Body{Cluster: "lane", Seq: 1, Prev: f.state.Head.Hash, Type: typ, Payload: mustJSON(t, payload)}
	}
	policy := Policy{Allowlist: canonicalAllowlist(t, "l")}
	for _, tc := range []struct {
		name   string
		key    *ecdsa.PrivateKey
		body   Body
		accept bool
	}{
		{
			name:   "policy key signs a policy",
			key:    f.policy,
			body:   stamp(TypePolicy, policy),
			accept: true,
		},
		{
			name: "other key signs a policy",
			key:  f.rotated,
			body: stamp(TypePolicy, policy),
		},
		{
			name:   "policy key rotates the policy keys",
			key:    f.policy,
			body:   stamp(TypePolicyKeys, PolicyKeys{Keys: f.rotatedPEM}),
			accept: true,
		},
		{
			name: "other key rotates the policy keys",
			key:  f.rotated,
			body: stamp(TypePolicyKeys, PolicyKeys{Keys: f.rotatedPEM}),
		},
		{
			name: "member key signs a policy",
			key:  f.member,
			body: stamp(TypePolicy, policy),
		},
		{
			name:   "member key names a member",
			key:    f.member,
			body:   stamp(TypeMember, Member{Slot: 1, Key: stranger}),
			accept: true,
		},
		{
			name: "policy key names a member",
			key:  f.policy,
			body: stamp(TypeMember, Member{Slot: 1, Key: stranger}),
		},
		{
			name:   "policy key writes a secret",
			key:    f.policy,
			body:   stamp(TypeSecret, Secret{Path: "/app/db", Sealed: &Hash{1}}),
			accept: true,
		},
		{
			name: "other key writes a secret",
			key:  f.rotated,
			body: stamp(TypeSecret, Secret{Path: "/app/db", Sealed: &Hash{1}}),
		},
		{
			name: "member key writes a secret",
			key:  f.member,
			body: stamp(TypeSecret, Secret{Path: "/app/db", Sealed: &Hash{1}}),
		},
		{
			name: "operator-keys entry",
			key:  f.policy,
			body: stamp("operator-keys", PolicyKeys{Keys: f.rotatedPEM}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := Sign(tc.key, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.state.Apply(e); tc.accept != (err == nil) {
				t.Errorf("Apply(%s) = %v, want accepted: %t", e.Body, err, tc.accept)
			}
		})
	}
}

// withManifest is body with a manifest member, which no body may carry.
func withManifest(body []byte, manifest string) []byte {
	return []byte(strings.Replace(string(body), `"payload":`, `"manifest":`+manifest+`,"payload":`, 1))
}

// TestPolicyBodyMembers is one row per body a policy key signs that a chain
// with policy keys refuses.
func TestPolicyBodyMembers(t *testing.T) {
	f := newPolicyFixture(t)
	policy := mustJSON(t, Policy{Allowlist: canonicalAllowlist(t, "l")})
	good, err := f.state.SignPolicy(f.policy, TypePolicy, policy)
	if err != nil {
		t.Fatal(err)
	}
	next, err := f.state.Apply(good)
	if err != nil {
		t.Fatal(err)
	}
	manifest := string(mustJSON(t, next.Documents().Digests()))
	secret, err := f.state.SignPolicy(f.policy, TypeSecret, mustJSON(t, Secret{Path: "/app/db", Sealed: &Hash{1}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  *ecdsa.PrivateKey
		body []byte
	}{
		{name: "manifest", key: f.policy, body: withManifest(good.Body, manifest)},
		{name: "null manifest", key: f.policy, body: withManifest(good.Body, "null")},
		{name: "manifest on a secret", key: f.policy, body: withManifest(secret.Body, manifest)},
		{name: "body member in another case", key: f.policy, body: []byte(strings.Replace(string(good.Body), `"cluster":`, `"Cluster":`, 1))},
		{name: "payload member in another case", key: f.policy, body: []byte(strings.Replace(string(good.Body), `"allowlist":{`, `"Allowlist":{`, 1))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := signRaw(t, tc.key, tc.body)
			if _, err := f.state.Apply(e); err == nil {
				t.Errorf("Apply(%s) accepted", e.Body)
			}
		})
	}
}

// The documents follow every policy entry, a rotation retires the old keys,
// and an accepted entry names itself as the setter of the accepted builds.
func TestPolicyFold(t *testing.T) {
	f := newPolicyFixture(t)
	sum := func(b []byte) string {
		d := sha256.Sum256(b)
		return "sha256:" + hex.EncodeToString(d[:])
	}
	route := []byte(`{"routes":[]}`)
	f.apply(t, f.signPolicy(t, f.policy, TypePolicy, Policy{Allowlist: canonicalAllowlist(t, "a")}))
	f.apply(t, f.signPolicy(t, f.policy, TypeRoutes, Routes{Manifest: route}))
	f.apply(t, f.signPolicy(t, f.policy, TypeNodes, Nodes{Nodes: build.Measurements}))
	accepted := f.signPolicy(t, f.policy, TypeAccepted, Accepted{Accepted: []Build{build}})
	f.apply(t, accepted)
	if got, want := f.state.Documents().Accepted, (Ref{Seq: 4, Hash: accepted.Hash()}); got != want {
		t.Errorf("accepted builds set by %s, want %s", got, want)
	}
	f.apply(t, f.signPolicy(t, f.policy, TypePolicyKeys, PolicyKeys{Keys: f.rotatedPEM}))
	if _, err := f.state.SignPolicy(f.policy, TypePolicy, mustJSON(t, Policy{Allowlist: canonicalAllowlist(t, "b")})); err == nil {
		t.Error("SignPolicy signed with a retired policy key")
	}
	f.apply(t, f.signPolicy(t, f.rotated, TypePolicy, Policy{Allowlist: canonicalAllowlist(t, "b")}))

	rotatedKeys, err := ParseKeys([]byte(f.rotatedPEM))
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := KeySetDigest(rotatedKeys)
	if err != nil {
		t.Fatal(err)
	}
	routeDigest := routes.Digest(route)
	want := Digests{
		Allowlist:  sum(f.state.Policy),
		Routes:     "sha256:" + hex.EncodeToString(routeDigest[:]),
		Nodes:      sum([]byte(build.Measurements)),
		Accepted:   "4:" + accepted.Hash().String(),
		PolicyKeys: "sha256:" + hex.EncodeToString(rotated[:]),
	}
	if got := f.state.Documents().Digests(); got != want {
		t.Errorf("documents after the fold = %+v, want %+v", got, want)
	}
	if p := f.state.NewestPolicy; p == nil || p.Seq != 6 || p.Hash != f.state.Head.Hash {
		t.Errorf("newest policy entry = %+v, want the head %d:%s", p, f.state.Head.Seq, f.state.Head.Hash)
	}
}

func TestSignPolicyRefuses(t *testing.T) {
	f := newPolicyFixture(t)
	for _, tc := range []struct {
		name    string
		key     *ecdsa.PrivateKey
		typ     Type
		payload json.RawMessage
	}{
		{
			name:    "member entry",
			key:     f.policy,
			typ:     TypeMember,
			payload: mustJSON(t, Member{Slot: 1, Key: f.members[1]}),
		},
		{
			name:    "key outside the policy keys",
			key:     f.rotated,
			typ:     TypeNodes,
			payload: mustJSON(t, Nodes{Nodes: build.Measurements}),
		},
		{
			name:    "invalid payload",
			key:     f.policy,
			typ:     TypeNodes,
			payload: mustJSON(t, Nodes{Nodes: "{}"}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.state.SignPolicy(tc.key, tc.typ, tc.payload); err == nil {
				t.Errorf("SignPolicy(%s, %s) signed", tc.typ, tc.payload)
			}
		})
	}
}

// Every node image of a nodes entry embeds its launch file and names no
// launch_file_field.
func TestPolicyNodes(t *testing.T) {
	register := strings.Repeat("b2", 48)
	for _, tc := range []struct {
		name   string
		nodes  string
		accept bool
	}{
		{
			name:   "launch file",
			nodes:  build.Measurements,
			accept: true,
		},
		{
			name:  "launch file digest",
			nodes: `{"schema_version":"2","tee":"sev-snp","measurements":[{"name":"n","measurement":"` + strings.Repeat("a1", 48) + `","launch_file_digest":"` + strings.Repeat("c3", 32) + `"}]}`,
		},
		{
			name:  "launch file field",
			nodes: `{"schema_version":"3","tee":"tdx","measurements":[{"name":"n","mrtd":"` + testutil.TestMeasurement + `","rtmr":[null,"` + register + `","` + register + `",null],"launch_file":"x","launch_file_field":"init_data"}]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckNodes([]byte(tc.nodes)); err != nil {
				t.Fatalf("CheckNodes(%s) = %v; the row tests the policy rule only", tc.nodes, err)
			}
			f := newPolicyFixture(t)
			_, err := f.state.SignPolicy(f.policy, TypeNodes, mustJSON(t, Nodes{Nodes: tc.nodes}))
			if tc.accept != (err == nil) {
				t.Errorf("SignPolicy(nodes %s) = %v, want accepted: %t", tc.nodes, err, tc.accept)
			}
		})
	}
}

func TestFixesRTMR3(t *testing.T) {
	for _, tc := range []struct {
		rtmr  string
		fixes bool
	}{
		{rtmr: `[null,"a","b","c"]`, fixes: true},
		{rtmr: `[null,"a","b",null]`},
		{rtmr: `[null,"a","b"]`},
		{rtmr: `[]`},
	} {
		if got, err := fixesRTMR3(json.RawMessage(tc.rtmr)); err != nil || got != tc.fixes {
			t.Errorf("fixesRTMR3(%s) = %t, %v; want %t", tc.rtmr, got, err, tc.fixes)
		}
	}
}

// TestPolicyEncodings holds a chain to the one encoding a client verifier
// reads of every signature and of a route manifest.
func TestPolicyEncodings(t *testing.T) {
	f := newPolicyFixture(t)
	routes := f.signPolicy(t, f.policy, TypeRoutes, Routes{Manifest: []byte("A")})
	accepted := f.signPolicy(t, f.policy, TypeAccepted, Accepted{Accepted: []Build{build}})
	secret, err := Sign(f.policy, Body{Cluster: "lane", Seq: 1, Prev: f.state.Head.Hash, Type: TypeSecret, Payload: mustJSON(t, Secret{Path: "/app/db", Sealed: &Hash{1}})})
	if err != nil {
		t.Fatal(err)
	}
	_, joiner := key(t)
	member, err := Sign(f.member, Body{Cluster: "lane", Seq: 1, Prev: f.state.Head.Hash, Type: TypeMember, Payload: mustJSON(t, Member{Slot: 1, Key: joiner})})
	if err != nil {
		t.Fatal(err)
	}
	edit := func(e Entry, old, replacement string) Entry {
		t.Helper()
		body := strings.Replace(string(e.Body), old, replacement, 1)
		if body == string(e.Body) {
			t.Fatalf("%q is not in %s", old, e.Body)
		}
		return signRaw(t, f.policy, []byte(body))
	}
	spaced := func(e Entry) Entry { e.Sig = " " + e.Sig; return e }
	for _, tc := range []struct {
		name   string
		entry  Entry
		accept bool
	}{
		{name: "route manifest", entry: routes, accept: true},
		{name: "route manifest without a token", entry: edit(routes, `,"token":""`, ``), accept: true},
		{name: "route manifest with a null token", entry: edit(routes, `"token":""`, `"token":null`), accept: true},
		{name: "route manifest with nonzero padding bits", entry: edit(routes, `"QQ=="`, `"QR=="`)},
		{name: "route manifest with a newline", entry: edit(routes, `"QQ=="`, `"Q\nQ=="`)},
		{name: "build member name in another case", entry: edit(accepted, `"version":`, `"Version":`)},
		{name: "policy signature after a space", entry: spaced(routes)},
		{name: "policy signature with a newline", entry: Entry{Body: routes.Body, Sig: routes.Sig + "\n"}},
		{name: "secret signature after a space", entry: spaced(secret)},
		{name: "member signature after a space", entry: spaced(member)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.state.Apply(tc.entry); tc.accept != (err == nil) {
				t.Errorf("Apply(%s, sig %q) = %v, want accepted: %t", tc.entry.Body, tc.entry.Sig, err, tc.accept)
			}
		})
	}
}
