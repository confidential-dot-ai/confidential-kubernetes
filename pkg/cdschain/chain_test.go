package cdschain

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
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
	op, member *ecdsa.PrivateKey
	opPEM      string
	members    []string
	state      *State
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	f := fixture{}
	f.op, f.opPEM = key(t)
	var mPEM string
	f.member, mPEM = key(t)
	_, m1 := key(t)
	_, m2 := key(t)
	_, ca := key(t)
	f.members = []string{mPEM, m1, m2}
	g, err := Sign(f.op, Body{Cluster: "lane", Type: TypeGenesis, Payload: mustJSON(t, Genesis{
		Endpoints: []string{"a:1", "b:1", "c:1"}, Members: f.members, OperatorKeys: f.opPEM, CAKey: ca, Accepted: []Build{build},
	})})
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
	ok := next(TypeOperatorKeys, OperatorKeys{Keys: f.opPEM})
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
		{"wrong seq", f.op, func() Body { b := ok; b.Seq = 2; return b }(), nil},
		{"wrong prev", f.op, func() Body { b := ok; b.Prev = Hash{1}; return b }(), nil},
		{"other cluster", f.op, func() Body { b := ok; b.Cluster = "other"; return b }(), nil},
		{"not an operator", strangerKey, ok, nil},
		{"member signs a policy", f.member, next(TypeOperatorKeys, OperatorKeys{Keys: f.opPEM}), nil},
		{"member slot out of range", f.member, next(TypeMember, Member{Slot: 3, Key: stranger}), nil},
		{"member key twice", f.op, next(TypeMember, Member{Slot: 1, Key: f.members[0]}), nil},
		{"member key not P-256", f.op, next(TypeMember, Member{Slot: 1, Key: p384PEM(t)}), nil},
		{"empty accepted set", f.op, next(TypeAccepted, Accepted{}), nil},
		{"build binds no launch file", f.op, next(TypeAccepted, Accepted{Accepted: []Build{unbound}}), nil},
		{"build twice", f.op, next(TypeAccepted, Accepted{Accepted: []Build{build, build}}), nil},
		{"version not semver", f.op, next(TypeAccepted, Accepted{Accepted: []Build{{Measurements: build.Measurements, Version: "1.0"}}}), nil},
		{"nodes bind no launch", f.op, next(TypeNodes, Nodes{Nodes: unbound.Measurements}), nil},
		{"nodes name no image", f.op, next(TypeNodes, Nodes{Nodes: `{"schema_version":"2","tee":"sev-snp","measurements":[]}`}), nil},
		{"nodes not a measurements document", f.op, next(TypeNodes, Nodes{Nodes: "{}"}), nil},
		{"member writes nodes", f.member, next(TypeNodes, Nodes{Nodes: build.Measurements}), nil},
		{"secret path not canonical", f.op, next(TypeSecret, Secret{Path: "/app//db", Sealed: &Hash{1}}), nil},
		{"delete of no secret", f.op, next(TypeSecret, Secret{Path: "/app/db"}), nil},
		{"member writes a secret", f.member, next(TypeSecret, Secret{Path: "/app/db", Sealed: &Hash{1}}), nil},
		{"policy not canonical", f.op, next(TypePolicy, Policy{Allowlist: json.RawMessage(reordered)}), nil},
		{"member names no slot", f.member, Body{}, []byte(`{"v":1,"cluster":"lane","seq":1,"prev":"` + f.state.Head.Hash.String() + `","type":"member","payload":{"key":` + string(mustJSON(t, stranger)) + `}}`)},
		{"member slot is null", f.member, Body{}, []byte(`{"v":1,"cluster":"lane","seq":1,"prev":"` + f.state.Head.Hash.String() + `","type":"member","payload":{"slot":null,"key":` + string(mustJSON(t, stranger)) + `}}`)},
		{"unknown type", f.op, next("raise-floor", Accepted{}), nil},
		{"second genesis", f.op, next(TypeGenesis, Genesis{}), nil},
		{"unknown field", f.op, Body{}, []byte(`{"v":1,"cluster":"lane","seq":1,"prev":"` + f.state.Head.Hash.String() + `","type":"operator-keys","payload":{"keys":` + string(mustJSON(t, f.opPEM)) + `},"x":1}`)},
		{"duplicate key", f.op, Body{}, []byte(`{"v":1,"v":1,"cluster":"lane","seq":1,"prev":"` + f.state.Head.Hash.String() + `","type":"operator-keys","payload":{"keys":` + string(mustJSON(t, f.opPEM)) + `}}`)},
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
	e, _ := Sign(f.op, ok)
	if _, err := f.state.Apply(e); err != nil {
		t.Fatalf("negative control: %v", err)
	}
	raw := signRaw(t, f.op, []byte(`{"v":1,"cluster":"lane","seq":1,"prev":"`+f.state.Head.Hash.String()+`","type":"operator-keys","payload":{"keys":`+string(mustJSON(t, f.opPEM))+`}}`))
	if _, err := f.state.Apply(raw); err != nil {
		t.Fatalf("negative control (raw): %v", err)
	}
	e, _ = Sign(f.op, next(TypeNodes, Nodes{Nodes: build.Measurements}))
	if s, err := f.state.Apply(e); err != nil || s.Nodes != build.Measurements {
		t.Fatalf("a nodes entry binding its launch: %v", err)
	}
	e, _ = Sign(f.op, next(TypePolicy, Policy{Allowlist: json.RawMessage(policy)}))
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
		e, err := Sign(f.op, Body{Cluster: "lane", Seq: s.Head.Seq + 1, Prev: s.Head.Hash, Type: TypeSecret, Payload: mustJSON(t, p)})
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
						body.Payload = mustJSON(t, Genesis{
							Endpoints:    f.state.Endpoints,
							Members:      f.members,
							OperatorKeys: f.opPEM,
							CAKey:        f.opPEM,
							Accepted:     tc.builds,
						})
					} else {
						body.Seq, body.Prev = f.state.Head.Seq+1, f.state.Head.Hash
						body.Payload = mustJSON(t, Accepted{Accepted: tc.builds})
					}
					entry, err := Sign(f.op, body)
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
	op, opPEM := key(t)
	_, m := key(t)
	p384 := p384PEM(t)
	for name, g := range map[string]Genesis{
		"member key not P-256": {Endpoints: []string{"a:1"}, Members: []string{p384}, OperatorKeys: opPEM, CAKey: m, Accepted: []Build{build}},
		"two endpoints":        {Endpoints: []string{"a:1", "b:1"}, Members: []string{m, m}, OperatorKeys: opPEM, CAKey: m, Accepted: []Build{build}},
		"members short":        {Endpoints: []string{"a:1"}, OperatorKeys: opPEM, CAKey: m, Accepted: []Build{build}},
		"no accepted build":    {Endpoints: []string{"a:1"}, Members: []string{m}, OperatorKeys: opPEM, CAKey: m},
	} {
		e, _ := Sign(op, Body{Cluster: "lane", Type: TypeGenesis, Payload: mustJSON(t, g)})
		if _, err := VerifyGenesis(e); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	other, _ := key(t)
	e, _ := Sign(other, Body{Cluster: "lane", Type: TypeGenesis, Payload: mustJSON(t, Genesis{Endpoints: []string{"a:1"}, Members: []string{m}, OperatorKeys: opPEM, CAKey: m, Accepted: []Build{build}})})
	if _, err := VerifyGenesis(e); err == nil {
		t.Error("a genesis not signed by its own operator keys verified")
	}
}

// The hash covers the body only: a second signature names the same entry.
func TestHashIgnoresSignature(t *testing.T) {
	f := newFixture(t)
	b := Body{Cluster: "lane", Seq: 1, Prev: f.state.Head.Hash, Type: TypeOperatorKeys, Payload: mustJSON(t, OperatorKeys{Keys: f.opPEM})}
	e1, _ := Sign(f.op, b)
	e2, _ := Sign(f.op, b)
	if e1.Sig == e2.Sig || e1.Hash() != e2.Hash() {
		t.Fatal("re-signing changed the entry's identity, or ECDSA is deterministic")
	}
}

func TestGenesisMemberReportData(t *testing.T) {
	member, _ := key(t)
	ca, _ := key(t)
	otherMember, _ := key(t)
	otherCA, _ := key(t)

	// Verify exact byte layout for both with-CA and zero-CA cases.
	for _, withCA := range []bool{true, false} {
		var caPub any
		var caField [32]byte
		if withCA {
			caPub = &ca.PublicKey
			caDER, err := x509.MarshalPKIXPublicKey(&ca.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			caField = sha256.Sum256(caDER)
		}
		memberDER, err := x509.MarshalPKIXPublicKey(&member.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		memberHash := sha256.Sum256(memberDER)

		h := sha512.New384()
		h.Write([]byte("c8s-genesis-member/v1\x00"))
		h.Write([]byte{4})
		h.Write([]byte("lane"))
		h.Write(binary.BigEndian.AppendUint32(nil, 2))
		h.Write(memberHash[:])
		h.Write(caField[:])
		want := h.Sum(nil)

		got, err := GenesisMemberReportData("lane", 2, &member.PublicKey, caPub)
		if err != nil {
			t.Fatalf("withCA=%v: %v", withCA, err)
		}
		if len(got) != 48 || !bytes.Equal(got, want) {
			t.Fatalf("withCA=%v: got %x, want %x", withCA, got, want)
		}
	}

	base, err := GenesisMemberReportData("lane", 0, &member.PublicKey, &ca.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string]struct {
		cluster string
		slot    int
		member  any
		ca      any
	}{
		"other cluster": {"other", 0, &member.PublicKey, &ca.PublicKey},
		"other slot":    {"lane", 1, &member.PublicKey, &ca.PublicKey},
		"other member":  {"lane", 0, &otherMember.PublicKey, &ca.PublicKey},
		"other CA":      {"lane", 0, &member.PublicKey, &otherCA.PublicKey},
		"no CA":         {"lane", 0, &member.PublicKey, nil},
	} {
		got, err := GenesisMemberReportData(other.cluster, other.slot, other.member, other.ca)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Equal(got, base) {
			t.Errorf("%s produced the same report data as base", name)
		}
	}

	if _, err := GenesisMemberReportData("lane", -1, &member.PublicKey, nil); err == nil {
		t.Error("negative slot accepted")
	}
	if _, err := GenesisMemberReportData(strings.Repeat("a", 256), 0, &member.PublicKey, nil); err == nil {
		t.Error("cluster > 255 bytes accepted")
	}
}

func TestHandoffGiverReportData(t *testing.T) {
	giver, _ := key(t)
	otherGiver, _ := key(t)
	sealSig := []byte("base64-handoff-sig")

	memberDER, err := x509.MarshalPKIXPublicKey(&giver.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	memberHash := sha256.Sum256(memberDER)
	sigHash := sha256.Sum256(sealSig)
	h := sha512.New384()
	h.Write([]byte("c8s-handoff-giver/v1\x00"))
	h.Write([]byte{4})
	h.Write([]byte("lane"))
	h.Write(binary.BigEndian.AppendUint32(nil, 1))
	h.Write(memberHash[:])
	h.Write(sigHash[:])
	var want [64]byte
	h.Sum(want[:0])

	got, err := HandoffGiverReportData("lane", 1, &giver.PublicKey, sealSig)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %x, want %x", got, want)
	}
	// Trailing 16 bytes must be zero-padded.
	if !bytes.Equal(got[sha512.Size384:], make([]byte, 16)) {
		t.Fatalf("trailing 16 bytes not zero: %x", got[sha512.Size384:])
	}

	for name, other := range map[string]struct {
		cluster string
		slot    uint32
		member  any
		sig     []byte
	}{
		"other cluster": {"other", 1, &giver.PublicKey, sealSig},
		"other slot":    {"lane", 2, &giver.PublicKey, sealSig},
		"other giver":   {"lane", 1, &otherGiver.PublicKey, sealSig},
		"other sig":     {"lane", 1, &giver.PublicKey, []byte("other-sig")},
	} {
		o, err := HandoffGiverReportData(other.cluster, other.slot, other.member, other.sig)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if o == got {
			t.Errorf("%s produced the same report data", name)
		}
	}

	if _, err := HandoffGiverReportData(strings.Repeat("a", 256), 0, &giver.PublicKey, sealSig); err == nil {
		t.Error("cluster > 255 bytes accepted")
	}
}

func TestGenesisEvidenceValidation(t *testing.T) {
	op, opPEM := key(t)
	_, m0 := key(t)
	_, m1 := key(t)
	_, m2 := key(t)
	_, ca := key(t)
	base := func(ev []MemberEvidence) Genesis {
		return Genesis{
			Endpoints:    []string{"a:1", "b:1", "c:1"},
			Members:      []string{m0, m1, m2},
			OperatorKeys: opPEM,
			CAKey:        ca,
			Accepted:     []Build{build},
			Evidence:     ev,
		}
	}

	// Valid evidence covering every slot succeeds.
	valid := base([]MemberEvidence{
		{Slot: 0, Evidence: []byte("ev0")},
		{Slot: 1, Evidence: []byte("ev1")},
		{Slot: 2, Evidence: []byte("ev2")},
	})
	e, err := Sign(op, Body{Cluster: "lane", Type: TypeGenesis, Payload: mustJSON(t, valid)})
	if err != nil {
		t.Fatal(err)
	}
	st, err := VerifyGenesis(e)
	if err != nil {
		t.Fatalf("valid genesis with evidence failed: %v", err)
	}
	if len(st.GenesisEvidence) != 3 {
		t.Fatalf("GenesisEvidence len = %d, want 3", len(st.GenesisEvidence))
	}
	for slot, seq := range st.MemberSeq {
		if seq != 0 {
			t.Errorf("MemberSeq[%d] = %d, want 0", slot, seq)
		}
	}

	for name, ev := range map[string][]MemberEvidence{
		"missing slot": {
			{Slot: 0, Evidence: []byte("ev0")},
			{Slot: 1, Evidence: []byte("ev1")},
		},
		"duplicate slot": {
			{Slot: 0, Evidence: []byte("ev0")},
			{Slot: 0, Evidence: []byte("ev0b")},
			{Slot: 2, Evidence: []byte("ev2")},
		},
		"negative slot": {
			{Slot: -1, Evidence: []byte("ev0")},
			{Slot: 1, Evidence: []byte("ev1")},
			{Slot: 2, Evidence: []byte("ev2")},
		},
		"out of range slot": {
			{Slot: 0, Evidence: []byte("ev0")},
			{Slot: 1, Evidence: []byte("ev1")},
			{Slot: 3, Evidence: []byte("ev3")},
		},
		"empty evidence": {
			{Slot: 0, Evidence: []byte("ev0")},
			{Slot: 1, Evidence: nil},
			{Slot: 2, Evidence: []byte("ev2")},
		},
	} {
		g, _ := Sign(op, Body{Cluster: "lane", Type: TypeGenesis, Payload: mustJSON(t, base(ev))})
		if _, err := VerifyGenesis(g); err == nil {
			t.Errorf("%s: verified, want error", name)
		}
	}

	// Absent or null slot in evidence JSON is refused.
	for name, evJSON := range map[string]string{
		"absent slot": `[{"evidence":"ZXY="}]`,
		"null slot":   `[{"slot":null,"evidence":"ZXY="}]`,
	} {
		rawPayload := `{"endpoints":["a:1"],"members":[` + string(mustJSON(t, m0)) + `],"operator_keys":` + string(mustJSON(t, opPEM)) + `,"ca_key":` + string(mustJSON(t, ca)) + `,"accepted":` + string(mustJSON(t, []Build{build})) + `,"evidence":` + evJSON + `}`
		g, _ := Sign(op, Body{Cluster: "lane", Type: TypeGenesis, Payload: json.RawMessage(rawPayload)})
		if _, err := VerifyGenesis(g); err == nil {
			t.Errorf("%s: verified, want error", name)
		}
	}
}

func TestMemberEntriesMemberOnlyWithGenesisEvidence(t *testing.T) {
	op, opPEM := key(t)
	m0Key, m0 := key(t)
	m1Key, m1 := key(t)
	_, m2 := key(t)
	m1NewKey, m1New := key(t)
	_, m2New := key(t)
	_, ca := key(t)

	// With genesis evidence: member entries MUST be signed by a current member key only.
	evGenesis, err := Sign(op, Body{Cluster: "lane", Type: TypeGenesis, Payload: mustJSON(t, Genesis{
		Endpoints:    []string{"a:1", "b:1", "c:1"},
		Members:      []string{m0, m1, m2},
		OperatorKeys: opPEM,
		CAKey:        ca,
		Accepted:     []Build{build},
		Evidence: []MemberEvidence{
			{Slot: 0, Evidence: []byte("ev0")},
			{Slot: 1, Evidence: []byte("ev1")},
			{Slot: 2, Evidence: []byte("ev2")},
		},
	})})
	if err != nil {
		t.Fatal(err)
	}
	st, err := VerifyGenesis(evGenesis)
	if err != nil {
		t.Fatal(err)
	}
	memberBody := Body{Cluster: "lane", Seq: 1, Prev: st.Head.Hash, Type: TypeMember, Payload: mustJSON(t, Member{Slot: 1, Key: m1New})}

	// Operator key must be refused for member entries.
	opSigned, err := Sign(op, memberBody)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Apply(opSigned); err == nil {
		t.Fatal("operator-signed member entry accepted on chain with genesis evidence")
	}

	// Current member key is accepted and records MemberSeq.
	memberSigned, err := Sign(m0Key, memberBody)
	if err != nil {
		t.Fatal(err)
	}
	st, err = st.Apply(memberSigned)
	if err != nil {
		t.Fatalf("member-signed member entry failed: %v", err)
	}
	if st.Members[1] != m1New || st.MemberSeq[1] != 1 {
		t.Fatalf("slot 1 = (%q, seq %d), want (%q, seq 1)", st.Members[1], st.MemberSeq[1], m1New)
	}

	// Replaced member key (m1Key) can no longer sign member entries, while m1NewKey can.
	nextBody := Body{Cluster: "lane", Seq: 2, Prev: st.Head.Hash, Type: TypeMember, Payload: mustJSON(t, Member{Slot: 2, Key: m2New})}
	if oldSigned, _ := Sign(m1Key, nextBody); func() error { _, err := st.Apply(oldSigned); return err }() == nil {
		t.Fatal("replaced member key signed a member entry")
	}
	newSigned, _ := Sign(m1NewKey, nextBody)
	if st, err = st.Apply(newSigned); err != nil {
		t.Fatalf("new member key failed to sign member entry: %v", err)
	}
	if st.MemberSeq[2] != 2 {
		t.Fatalf("MemberSeq[2] = %d, want 2", st.MemberSeq[2])
	}

	// Without genesis evidence (backwards-compatible): operator key may still sign member entries.
	f := newFixture(t)
	opLegacy, _ := Sign(f.op, Body{Cluster: "lane", Seq: 1, Prev: f.state.Head.Hash, Type: TypeMember, Payload: mustJSON(t, Member{Slot: 1, Key: m1New})})
	if _, err := f.state.Apply(opLegacy); err != nil {
		t.Fatalf("legacy operator-signed member entry failed: %v", err)
	}
}
