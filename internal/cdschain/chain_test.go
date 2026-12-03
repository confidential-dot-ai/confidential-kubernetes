package cdschain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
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

const connectedLaunchFile = "schemaVersion: c8s-ta/v1"

// launchFileCarrying is a Trust Authority launch file that carries generationFile.
func launchFileCarrying(generationFile string) string {
	return connectedLaunchFile + "\ncollateral: " + strconv.Quote(generationFile)
}

// tdxBuild is a TDX Trust Authority image at mrtd, bound to launchFile.
func tdxBuild(mrtd, launchFile string) Build {
	return Build{Measurements: testutil.TDXTAPinDocument(mrtd, launchFile), Version: "v1.0.0"}
}

// genesisAccepting is a genesis of f's cluster that accepts created alone.
func (f fixture) genesisAccepting(t *testing.T, created Build) Entry {
	t.Helper()
	_, caPEM := key(t)
	genesis, err := Sign(f.op, Body{Cluster: f.state.Cluster, Type: TypeGenesis, Payload: mustJSON(t, Genesis{
		Endpoints:    f.state.Endpoints,
		Members:      f.members,
		OperatorKeys: f.opPEM,
		CAKey:        caPEM,
		Accepted:     []Build{created},
	})})
	if err != nil {
		t.Fatal(err)
	}
	return genesis
}

func TestAcceptedBuildsKeepTheModeTheChainWasCreatedIn(t *testing.T) {
	offlineLaunchFile := launchFileCarrying(testutil.GenerationFile)
	for name, tc := range map[string]struct {
		created  string
		accepted string
		refusal  string
	}{
		"an offline chain, a new image on its launch file": {
			created:  offlineLaunchFile,
			accepted: offlineLaunchFile,
		},
		"an offline chain, a launch file with a later generation": {
			created:  offlineLaunchFile,
			accepted: launchFileCarrying(testutil.LaterGenerationFile),
			refusal:  "an offline cluster keeps the launch file",
		},
		"an offline chain, its generation in a launch file with other settings": {
			created:  offlineLaunchFile,
			accepted: offlineLaunchFile + "\nclusterID: another",
			refusal:  "an offline cluster keeps the launch file",
		},
		"an offline chain, a connected launch file": {
			created:  offlineLaunchFile,
			accepted: connectedLaunchFile,
			refusal:  "an offline cluster keeps the launch file",
		},
		"a connected chain, another connected launch file": {
			created:  connectedLaunchFile,
			accepted: connectedLaunchFile + "\nclusterID: another",
		},
		"a connected chain, a launch file with a generation": {
			created:  connectedLaunchFile,
			accepted: offlineLaunchFile,
			refusal:  "a connected cluster stays connected",
		},
		"a connected chain, a launch file whose collateral is not a generation": {
			created:  connectedLaunchFile,
			accepted: launchFileCarrying("{}"),
			refusal:  "not a generation file",
		},
	} {
		f := newFixture(t)
		created, err := VerifyGenesis(f.genesisAccepting(t, tdxBuild(testutil.TestMeasurement, tc.created)))
		if err != nil {
			t.Fatalf("%s: genesis: %v", name, err)
		}
		entry, err := Sign(f.op, Body{
			Cluster: created.Cluster,
			Seq:     created.Head.Seq + 1,
			Prev:    created.Head.Hash,
			Type:    TypeAccepted,
			Payload: mustJSON(t, Accepted{Accepted: []Build{tdxBuild(testutil.NextTAImage, tc.accepted)}}),
		})
		if err != nil {
			t.Fatal(err)
		}
		next, err := created.Apply(entry)
		checkRefusal(t, name+": Apply", err, tc.refusal)
		if err == nil && string(next.LaunchFile) != tc.created {
			t.Errorf("%s: the chain's launch file changed to %q", name, next.LaunchFile)
		}
	}
}

func TestGenesisRefusesALaunchFileWhoseCollateralIsNotAGeneration(t *testing.T) {
	f := newFixture(t)
	for name, collateral := range map[string]string{
		"null":            "null",
		"an empty file":   `""`,
		"an empty object": `'{}'`,
	} {
		launchFile := connectedLaunchFile + "\ncollateral: " + collateral
		genesis := f.genesisAccepting(t, tdxBuild(testutil.TestMeasurement, launchFile))
		if _, err := VerifyGenesis(genesis); err == nil || !strings.Contains(err.Error(), "not a generation file") {
			t.Errorf("collateral %s: VerifyGenesis = %v, want a refusal of the collateral", name, err)
		}
	}
}

// snpBuild is an SEV-SNP Trust Authority image at measurement, bound to launchFile.
func snpBuild(measurement, launchFile string) Build {
	return Build{Measurements: testutil.TAPinDocument(measurement, launchFile), Version: "v1.0.0"}
}

func TestAnOfflineChainRunsOnTDXOnly(t *testing.T) {
	offlineLaunchFile := launchFileCarrying(testutil.GenerationFile)
	const offTDX = "an offline cluster runs on tdx only, not on sev-snp"
	f := newFixture(t)
	_, err := VerifyGenesis(f.genesisAccepting(t, snpBuild(testutil.TestMeasurement, offlineLaunchFile)))
	checkRefusal(t, "an offline genesis on SEV-SNP: VerifyGenesis", err, offTDX)
	tdxNodes := Nodes{Nodes: tdxBuild(testutil.NextTAImage, "a node's launch file").Measurements}
	snpNodes := Nodes{Nodes: snpBuild(testutil.NextTAImage, "a node's launch file").Measurements}
	for name, tc := range map[string]struct {
		created Build
		entry   Type
		payload any
		refusal string
	}{
		"an offline chain, SEV-SNP builds on its launch file": {tdxBuild(testutil.TestMeasurement, offlineLaunchFile), TypeAccepted, Accepted{Accepted: []Build{snpBuild(testutil.NextTAImage, offlineLaunchFile)}}, offTDX},
		"an offline chain, a TDX node set":                    {tdxBuild(testutil.TestMeasurement, offlineLaunchFile), TypeNodes, tdxNodes, ""},
		"an offline chain, an SEV-SNP node set":               {tdxBuild(testutil.TestMeasurement, offlineLaunchFile), TypeNodes, snpNodes, offTDX},
		"a connected chain, SEV-SNP builds":                   {snpBuild(testutil.TestMeasurement, connectedLaunchFile), TypeAccepted, Accepted{Accepted: []Build{snpBuild(testutil.NextTAImage, connectedLaunchFile)}}, ""},
		"a connected chain, an SEV-SNP node set":              {snpBuild(testutil.TestMeasurement, connectedLaunchFile), TypeNodes, snpNodes, ""},
	} {
		created, err := VerifyGenesis(f.genesisAccepting(t, tc.created))
		if err != nil {
			t.Fatalf("%s: genesis: %v", name, err)
		}
		entry, err := Sign(f.op, Body{Cluster: created.Cluster, Seq: created.Head.Seq + 1, Prev: created.Head.Hash, Type: tc.entry, Payload: mustJSON(t, tc.payload)})
		if err != nil {
			t.Fatal(err)
		}
		_, err = created.Apply(entry)
		checkRefusal(t, name+": Apply", err, tc.refusal)
	}
}

// checkRefusal fails t unless err holds refusal, or is nil where refusal is empty.
func checkRefusal(t *testing.T, call string, err error, refusal string) {
	t.Helper()
	if refusal == "" {
		if err != nil {
			t.Errorf("%s = %v, want no error", call, err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("%s = %v, want a refusal holding %q", call, err, refusal)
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
