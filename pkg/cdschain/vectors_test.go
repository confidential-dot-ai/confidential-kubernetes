package cdschain_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/keyset"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

const (
	vectorsPath   = "testdata/policy_log_vectors.json"
	vectorsFormat = "c8s-policy-log-vectors/v1"
	// writeVectors regenerates the committed vectors. ECDSA signatures are
	// randomised, so a regeneration changes every signature and hash.
	writeVectors = "C8S_WRITE_POLICY_LOG_VECTORS"
	signDomain   = "c8s-cds-chain-sign-v1\x00"
)

type ref struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

func (r ref) parse(t *testing.T) cdschain.Ref {
	t.Helper()
	h, err := hex.DecodeString(r.Hash)
	if err != nil || len(h) != sha256.Size {
		t.Fatalf("hash %q: %v", r.Hash, err)
	}
	return cdschain.Ref{Seq: r.Seq, Hash: [sha256.Size]byte(h)}
}

func toRef(r cdschain.Ref) ref { return ref{Seq: r.Seq, Hash: hex.EncodeToString(r.Hash[:])} }

type vectors struct {
	Format      string `json:"format"`
	Description string `json:"description"`
	// ErrorCodes are every code a client reports.
	ErrorCodes    []string            `json:"error_codes"`
	Cluster       string              `json:"cluster"`
	PolicyKeysPEM string              `json:"policy_keys_pem"`
	Pin           string              `json:"pin"`
	CAKeyPEM      string              `json:"ca_key_pem"`
	Signers       map[string]string   `json:"signers"`
	Pages         []string            `json:"pages"`
	Head          ref                 `json:"head"`
	Entries       []entryVector       `json:"entries"`
	Manifests     []manifestVector    `json:"manifests"`
	Documents     []documentsVector   `json:"documents"`
	Journal       []journalVector     `json:"journal"`
	RTMR3         rtmr3Vector         `json:"rtmr3"`
	Leaf          []leafVector        `json:"leaf"`
	Freshness     []freshnessVector   `json:"freshness"`
	State         []stateVector       `json:"state"`
	Floor         []floorVector       `json:"floor"`
	NodeImages    []nodeImagesVector  `json:"node_images"`
	NodeInForce   []nodeInForceVector `json:"node_image_in_force"`
	Unproven      []unprovenVector    `json:"unproven_position"`
	Invalid       []invalidVector     `json:"invalid"`
}

type entryVector struct {
	Seq    uint64 `json:"seq"`
	Type   string `json:"type"`
	Hash   string `json:"hash"`
	Signer string `json:"signer"`
	// Event is the journal line of a policy entry, "" for any other entry.
	Event string `json:"event"`
}

type manifestVector struct {
	Seq      uint64            `json:"seq"`
	Hash     string            `json:"hash"`
	Type     string            `json:"type"`
	Manifest cdschain.Manifest `json:"manifest"`
}

type documentsVector struct {
	Seq            uint64           `json:"seq"`
	Allowlist      string           `json:"allowlist"`
	AllowlistB64   string           `json:"allowlist_b64"`
	Routes         string           `json:"routes"`
	RoutesB64      string           `json:"routes_b64"`
	Nodes          string           `json:"nodes"`
	NodesDocument  string           `json:"nodes_document"`
	Accepted       string           `json:"accepted"`
	AcceptedBuilds []cdschain.Build `json:"accepted_builds"`
	PolicyKeys     string           `json:"policy_keys"`
}

type journalVector struct {
	Name     string   `json:"name"`
	Lines    []string `json:"lines"`
	Position *ref     `json:"position"`
	Error    string   `json:"error"`
}

type rtmr3Vector struct {
	// Image names the node image at Position whose origin is Seed.
	Image            string   `json:"image"`
	LaunchFileB64    string   `json:"launch_file_b64"`
	LaunchFileDigest string   `json:"launch_file_digest"`
	Seed             string   `json:"seed"`
	Lines            []string `json:"lines"`
	RTMR3            string   `json:"rtmr3"`
	Position         ref      `json:"position"`
}

type leafVector struct {
	Name string `json:"name"`
	// NotBefore, NotAfter and Now are Unix seconds.
	NotBefore int64  `json:"not_before"`
	NotAfter  int64  `json:"not_after"`
	Now       int64  `json:"now"`
	Error     string `json:"error"`
}

type nodeImageVector struct {
	Name             string `json:"name"`
	TEE              string `json:"tee"`
	LaunchFileB64    string `json:"launch_file_b64"`
	LaunchFileDigest string `json:"launch_file_digest"`
	// Origin is the RTMR[3] register origin, "" on SEV-SNP.
	Origin string `json:"origin"`
}

type nodeImagesVector struct {
	Name   string            `json:"name"`
	Stamp  ref               `json:"stamp"`
	Images []nodeImageVector `json:"images"`
	Error  string            `json:"error"`
}

// nodeInForceVector takes image from the eligible images at stamp and checks
// it is in force at position.
type nodeInForceVector struct {
	Name     string `json:"name"`
	Stamp    ref    `json:"stamp"`
	Image    string `json:"image"`
	Position uint64 `json:"position"`
	Error    string `json:"error"`
}

type unprovenVector struct {
	Name     string `json:"name"`
	Stamp    ref    `json:"stamp"`
	OptedIn  bool   `json:"opted_in"`
	Position *ref   `json:"position"`
	Error    string `json:"error"`
}

type freshnessVector struct {
	Name     string `json:"name"`
	Position uint64 `json:"position"`
	Stamp    ref    `json:"stamp"`
	Error    string `json:"error"`
}

type stateVector struct {
	Name      string `json:"name"`
	Position  uint64 `json:"position"`
	Stamp     ref    `json:"stamp"`
	Allowlist string `json:"allowlist"`
	Routes    string `json:"routes"`
	Error     string `json:"error"`
}

type floorVector struct {
	Name     string `json:"name"`
	Position uint64 `json:"position"`
	Floor    ref    `json:"floor"`
	Error    string `json:"error"`
}

type invalidVector struct {
	Name  string   `json:"name"`
	Pin   string   `json:"pin"`
	Pages []string `json:"pages"`
	Error string   `json:"error"`
	// ReplicaAccepts says whether cdschain accepts the entries: a pin, a
	// page or a client rule refuses them.
	ReplicaAccepts bool `json:"replica_accepts"`
}

func TestVectors(t *testing.T) {
	if os.Getenv(writeVectors) == "1" {
		v := generate(t)
		check(t, v)
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := cdschain.DecodeStrict(data, &v); err != nil {
		t.Fatal(err)
	}
	if v.Format != vectorsFormat {
		t.Fatalf("format %q, want %q", v.Format, vectorsFormat)
	}
	if diff := cmp.Diff(errorCodes, v.ErrorCodes); diff != "" {
		t.Errorf("error codes (-cdschain +vectors):\n%s", diff)
	}
	check(t, v)
}

var errorCodes = []string{
	string(cdschain.CodeLogUnavailable),
	string(cdschain.CodeLogInvalid),
	string(cdschain.CodeNoPolicyRole),
	string(cdschain.CodeWrongPin),
	string(cdschain.CodeEvidenceInvalid),
	string(cdschain.CodeWrongCA),
	string(cdschain.CodeLeafInvalid),
	string(cdschain.CodeStampUnknown),
	string(cdschain.CodeJournalEmpty),
	string(cdschain.CodeJournalUnmapped),
	string(cdschain.CodeNodeImageDenied),
	string(cdschain.CodeNodeStale),
	string(cdschain.CodeStateMismatch),
	string(cdschain.CodeBelowFloor),
	string(cdschain.CodePositionUnproven),
}

func code(err error) string { return string(cdschain.CodeOf(err)) }

// pageEntries reads the entries of pages leniently, as a test of the
// replicas' rules needs them.
func pageEntries(t *testing.T, pages []string) []cdschain.Entry {
	t.Helper()
	var all []cdschain.Entry
	for _, p := range pages {
		var page struct {
			Entries []cdschain.Entry `json:"entries"`
		}
		if err := json.NewDecoder(strings.NewReader(p)).Decode(&page); err != nil {
			t.Fatalf("page %s: %v", p, err)
		}
		all = append(all, page.Entries...)
	}
	return all
}

func pagesOf(pages []string) [][]byte {
	out := make([][]byte, len(pages))
	for i, p := range pages {
		out[i] = []byte(p)
	}
	return out
}

func replicaAccepts(entries []cdschain.Entry) bool {
	_, err := cdschain.Verify(entries)
	return err == nil
}

func check(t *testing.T, v vectors) {
	t.Helper()
	pin, err := cdschain.ParsePolicyPin(v.Pin)
	if err != nil {
		t.Fatal(err)
	}
	if fromKeys, err := cdschain.NewPin(v.Cluster, []byte(v.PolicyKeysPEM)); err != nil || fromKeys != pin {
		t.Errorf("NewPin(%s, policy_keys_pem) = %v, %v; want %v", v.Cluster, fromKeys, err, pin)
	}
	l, err := cdschain.VerifyLog(pin, pagesOf(v.Pages)...)
	if err != nil {
		t.Fatalf("Verify(valid log) = %v", err)
	}
	if got := toRef(l.Head); got != v.Head {
		t.Errorf("verified head = %+v, want %+v", got, v.Head)
	}
	ca, err := cdschain.ParseKey(v.CAKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.CheckCA(ca); err != nil {
		t.Errorf("CheckCA(genesis CA key) = %v", err)
	}
	if err := l.CheckCA(nil); code(err) != "wrong_ca" {
		t.Errorf("CheckCA(nil) = %v, want wrong_ca", err)
	}

	checkEntries(t, v, l)
	checkDocuments(t, v, l)
	checkJournal(t, v, l)
	checkChecks(t, v, l)

	for _, tc := range v.Invalid {
		t.Run("invalid/"+tc.Name, func(t *testing.T) {
			pin, err := cdschain.ParsePolicyPin(tc.Pin)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cdschain.VerifyLog(pin, pagesOf(tc.Pages)...); code(err) != tc.Error {
				t.Errorf("Verify = %v, want %s", err, tc.Error)
			}
			if got := replicaAccepts(pageEntries(t, tc.Pages)); got != tc.ReplicaAccepts {
				t.Errorf("cdschain accepts the entries: %t, want %t", got, tc.ReplicaAccepts)
			}
		})
	}
}

// checkEntries holds every entry to its vector, its signer and the state
// cdschain folds.
func checkEntries(t *testing.T, v vectors, l *cdschain.Log) {
	t.Helper()
	entries := pageEntries(t, v.Pages)
	if len(entries) != len(v.Entries) {
		t.Fatalf("%d entries in the pages, %d vectors", len(entries), len(v.Entries))
	}
	var state *cdschain.State
	var manifests []manifestVector
	for i, e := range entries {
		want := v.Entries[i]
		b, err := e.Decode()
		if err != nil {
			t.Fatal(err)
		}
		hash := e.Hash()
		if want.Seq != b.Seq || want.Type != string(b.Type) || want.Hash != hash.String() || !l.Holds(cdschain.Ref{Seq: b.Seq, Hash: hash}) {
			t.Errorf("entry %d = %d %s %s, want %+v", i, b.Seq, b.Type, hash, want)
		}
		signer, err := cdschain.ParseKey(v.Signers[want.Signer])
		if err != nil {
			t.Fatalf("signer %q: %v", want.Signer, err)
		}
		if err := e.VerifySignature([]*ecdsa.PublicKey{signer}); err != nil {
			t.Errorf("entry %d not signed by %s: %v", i, want.Signer, err)
		}
		if b.Type.IsPolicy() != (want.Event != "") || b.Type.IsPolicy() && want.Event != cdschain.EventLine(hash) {
			t.Errorf("entry %d event = %q, want %q", i, want.Event, cdschain.EventLine(hash))
		}
		if i == 0 {
			state, err = cdschain.VerifyGenesis(e)
		} else {
			state, err = state.Apply(e)
		}
		if err != nil {
			t.Fatalf("cdschain refuses entry %d: %v", i, err)
		}
		if b.Type.IsPolicy() {
			manifests = append(manifests, manifestVector{
				Seq:      state.Manifest.Seq,
				Hash:     hex.EncodeToString(state.Manifest.Hash[:]),
				Type:     state.Manifest.Type,
				Manifest: state.Manifest.Manifest,
			})
		}
	}
	if diff := cmp.Diff(v.Manifests, manifests); diff != "" {
		t.Errorf("cdschain manifests (-vectors +cdschain):\n%s", diff)
	}
	var verified []manifestVector
	for _, e := range l.Policy {
		verified = append(verified, manifestVector{Seq: e.Seq, Hash: hex.EncodeToString(e.Hash[:]), Type: e.Type, Manifest: e.Manifest})
	}
	if diff := cmp.Diff(v.Manifests, verified); diff != "" {
		t.Errorf("cdschain manifests (-vectors +cdschain):\n%s", diff)
	}
}

func documentsAt(t *testing.T, l *cdschain.Log, seq uint64) documentsVector {
	t.Helper()
	d, ok := l.Documents(seq)
	if !ok {
		t.Fatalf("Documents(%d) past the head", seq)
	}
	m := d.Manifest()
	return documentsVector{
		Seq:            seq,
		Allowlist:      m.Allowlist,
		AllowlistB64:   base64.StdEncoding.EncodeToString(d.Allowlist),
		Routes:         m.Routes,
		RoutesB64:      base64.StdEncoding.EncodeToString(d.Routes),
		Nodes:          m.Nodes,
		NodesDocument:  d.Nodes,
		Accepted:       m.Accepted,
		AcceptedBuilds: d.AcceptedBuilds,
		PolicyKeys:     m.PolicyKeys,
	}
}

func checkDocuments(t *testing.T, v vectors, l *cdschain.Log) {
	t.Helper()
	for _, want := range v.Documents {
		if diff := cmp.Diff(want, documentsAt(t, l, want.Seq)); diff != "" {
			t.Errorf("Documents(%d) (-want +got):\n%s", want.Seq, diff)
		}
	}
	if _, ok := l.Documents(l.Head.Seq + 1); ok {
		t.Errorf("Documents(%d) past the head succeeded", l.Head.Seq+1)
	}
}

func checkJournal(t *testing.T, v vectors, l *cdschain.Log) {
	t.Helper()
	for _, tc := range v.Journal {
		got, err := l.Position(tc.Lines)
		if code(err) != tc.Error {
			t.Errorf("journal %s: Position = %v, want %q", tc.Name, err, tc.Error)
		}
		if tc.Position != nil && toRef(got) != *tc.Position {
			t.Errorf("journal %s: Position = %+v, want %+v", tc.Name, toRef(got), *tc.Position)
		}
	}
	r := v.RTMR3
	file, err := base64.StdEncoding.DecodeString(r.LaunchFileB64)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384(file)
	seed := runtimemeasure.Seed(file)
	if hex.EncodeToString(digest[:]) != r.LaunchFileDigest || hex.EncodeToString(seed[:]) != r.Seed {
		t.Errorf("rtmr3 launch file digest %x, seed %x; want %s, %s", digest, seed, r.LaunchFileDigest, r.Seed)
	}
	if got := runtimemeasure.FromDigestsSeeded(seed, r.Lines); hex.EncodeToString(got[:]) != r.RTMR3 {
		t.Errorf("rtmr3 replay = %x, want %s", got, r.RTMR3)
	}
	if got, err := l.Position(r.Lines); err != nil || toRef(got) != r.Position {
		t.Errorf("rtmr3 lines: Position = %+v, %v; want %+v", toRef(got), err, r.Position)
	}
	images, err := l.NodeImages(r.Position.parse(t))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(images, func(image cdschain.NodeImage) bool { return image.Name == r.Image })
	if i < 0 || hex.EncodeToString(images[i].Origin) != r.Seed || !bytes.Equal(images[i].LaunchFile, file) {
		t.Errorf("rtmr3: image %q at %+v does not have origin %s", r.Image, r.Position, r.Seed)
	}
}

func checkChecks(t *testing.T, v vectors, l *cdschain.Log) {
	t.Helper()
	for _, tc := range v.Freshness {
		if err := l.CheckFresh(tc.Position, tc.Stamp.parse(t)); code(err) != tc.Error {
			t.Errorf("freshness %s: CheckFresh = %v, want %q", tc.Name, err, tc.Error)
		}
	}
	for _, tc := range v.State {
		allowlist, err1 := hex.DecodeString(tc.Allowlist)
		routes, err2 := hex.DecodeString(tc.Routes)
		if err1 != nil || err2 != nil || len(allowlist) != sha256.Size || len(routes) != sha256.Size {
			t.Fatalf("state %s: digests %q, %q", tc.Name, tc.Allowlist, tc.Routes)
		}
		if err := l.CheckState(tc.Position, tc.Stamp.parse(t), [sha256.Size]byte(allowlist), [sha256.Size]byte(routes)); code(err) != tc.Error {
			t.Errorf("state %s: CheckState = %v, want %q", tc.Name, err, tc.Error)
		}
	}
	for _, tc := range v.Floor {
		if err := l.CheckFloor(tc.Position, tc.Floor.parse(t)); code(err) != tc.Error {
			t.Errorf("floor %s: CheckFloor = %v, want %q", tc.Name, err, tc.Error)
		}
	}
	for _, tc := range v.Leaf {
		if err := cdschain.CheckLeaf(time.Unix(tc.NotBefore, 0), time.Unix(tc.NotAfter, 0), time.Unix(tc.Now, 0)); code(err) != tc.Error {
			t.Errorf("leaf %s: CheckLeaf = %v, want %q", tc.Name, err, tc.Error)
		}
	}
	for _, tc := range v.Unproven {
		got, err := l.UnprovenPosition(tc.Stamp.parse(t), tc.OptedIn)
		if code(err) != tc.Error || tc.Position != nil && toRef(got) != *tc.Position {
			t.Errorf("unproven position %s: UnprovenPosition = %+v, %v; want %+v, %q", tc.Name, toRef(got), err, tc.Position, tc.Error)
		}
	}
	for _, tc := range v.NodeImages {
		images, err := l.NodeImages(tc.Stamp.parse(t))
		if code(err) != tc.Error {
			t.Errorf("node images %s: NodeImages = %v, want %q", tc.Name, err, tc.Error)
		}
		if diff := cmp.Diff(tc.Images, nodeImageVectors(images)); diff != "" {
			t.Errorf("node images %s (-want +got):\n%s", tc.Name, diff)
		}
	}
	for _, tc := range v.NodeInForce {
		images, err := l.NodeImages(tc.Stamp.parse(t))
		if err != nil {
			t.Fatalf("node image in force %s: NodeImages = %v", tc.Name, err)
		}
		i := slices.IndexFunc(images, func(image cdschain.NodeImage) bool { return image.Name == tc.Image })
		if i < 0 {
			t.Fatalf("node image in force %s: no image %q at %+v", tc.Name, tc.Image, tc.Stamp)
		}
		if err := l.CheckNodeImage(tc.Position, images[i]); code(err) != tc.Error {
			t.Errorf("node image in force %s: CheckNodeImage = %v, want %q", tc.Name, err, tc.Error)
		}
	}
}

func nodeImageVectors(images []cdschain.NodeImage) []nodeImageVector {
	var out []nodeImageVector
	for _, image := range images {
		out = append(out, nodeImageVector{
			Name:             image.Name,
			TEE:              image.TEE,
			LaunchFileB64:    base64.StdEncoding.EncodeToString(image.LaunchFile),
			LaunchFileDigest: hex.EncodeToString(image.LaunchFileDigest),
			Origin:           hex.EncodeToString(image.Origin),
		})
	}
	return out
}

// builder writes a log through cdschain, which checks every entry.
type builder struct {
	t       *testing.T
	state   *cdschain.State
	entries []cdschain.Entry
	signers []string
}

func (b *builder) add(e cdschain.Entry, signer string) cdschain.Entry {
	b.t.Helper()
	var err error
	if b.state == nil {
		b.state, err = cdschain.VerifyGenesis(e)
	} else {
		b.state, err = b.state.Apply(e)
	}
	if err != nil {
		b.t.Fatalf("cdschain refuses the %s entry: %v", signer, err)
	}
	b.entries = append(b.entries, e)
	b.signers = append(b.signers, signer)
	return e
}

func (b *builder) policy(key *ecdsa.PrivateKey, signer string, typ cdschain.Type, payload any) cdschain.Entry {
	b.t.Helper()
	e, err := b.state.SignPolicy(key, typ, mustJSON(b.t, payload))
	if err != nil {
		b.t.Fatal(err)
	}
	return b.add(e, signer)
}

func (b *builder) next(typ cdschain.Type, payload any) cdschain.Body {
	return cdschain.Body{Cluster: b.state.Cluster, Seq: b.state.Head.Seq + 1, Prev: b.state.Head.Hash, Type: typ, Payload: mustJSON(b.t, payload)}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newKey(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := cdschain.PublicKeyPEM(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k, p
}

func sign(t *testing.T, key *ecdsa.PrivateKey, body cdschain.Body) cdschain.Entry {
	t.Helper()
	e, err := cdschain.Sign(key, body)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func signRaw(t *testing.T, key *ecdsa.PrivateKey, body string) cdschain.Entry {
	t.Helper()
	sig, err := operatorauth.SignDetached(key, append([]byte(signDomain), body...))
	if err != nil {
		t.Fatal(err)
	}
	return cdschain.Entry{Body: []byte(body), Sig: sig}
}

// page is a log of entries from seq 0 in one page.
func page(t *testing.T, cluster string, entries []cdschain.Entry) string {
	t.Helper()
	return pageAt(t, cluster, headOf(entries, len(entries)-1), entries)
}

// pageAt is a page of entries whose hint is head, as a router sends the head
// of the whole log it holds on every page.
func pageAt(t *testing.T, cluster string, head cdschain.PageHead, entries []cdschain.Entry) string {
	t.Helper()
	return string(mustJSON(t, cdschain.Page{V: cdschain.Version, Cluster: cluster, Head: head, Entries: append([]cdschain.Entry{}, entries...)}))
}

// headOf is the head of a log of entries from seq 0 at seq, or the head of
// an empty log when seq is negative.
func headOf(entries []cdschain.Entry, seq int) cdschain.PageHead {
	if seq < 0 {
		return cdschain.PageHead{}
	}
	return cdschain.PageHead{Seq: uint64(seq), Hash: entries[seq].Hash()}
}

func canonical(t *testing.T, doc string) json.RawMessage {
	t.Helper()
	parsed, err := allowlist.ParseJSON([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsed.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func hashOf(e cdschain.Entry) [sha256.Size]byte { return [sha256.Size]byte(e.Hash()) }

// generate writes a log with every entry type, a rotation and an accepted
// entry, and the cases a verifier must answer about it.
func generate(t *testing.T) vectors {
	const cluster = "lane"
	op, opPEM := newKey(t, elliptic.P256())
	member, memberPEM := newKey(t, elliptic.P256())
	_, m1 := newKey(t, elliptic.P256())
	_, m2 := newKey(t, elliptic.P256())
	_, joiner := newKey(t, elliptic.P256())
	_, caPEM := newKey(t, elliptic.P384())
	policyKey, policyPEM := newKey(t, elliptic.P256())
	rotated, rotatedPEM := newKey(t, elliptic.P256())
	_, p384PEM := newKey(t, elliptic.P384())

	taBuild := cdschain.Build{Measurements: testutil.TAPinDocument(testutil.TestMeasurement, testutil.TALaunchFile), Version: "v1.0.0"}
	nextBuild := cdschain.Build{Measurements: testutil.TAPinDocument(testutil.NextTAImage, testutil.TALaunchFile), Version: "v1.1.0"}
	workerDocument := "schemaVersion: c8s-worker/v1\nta:\n  chain: \"0:<genesis>\"\n"
	register := strings.Repeat("b2", 48)
	tdxImage := func(name, launchFile, rtmr3 string) string {
		return `{"name":"` + name + `","mrtd":"` + testutil.TestMeasurement + `","rtmr":[null,"` + register + `","` + register + `",` + rtmr3 + `],"launch_file":` + string(mustJSON(t, launchFile)) + `}`
	}
	// worker-fixed pins RTMR[3], so no node that extends it can match it.
	nodes := `{"schema_version":"2","tee":"tdx","measurements":[` + tdxImage("worker", workerDocument, "null") + `,` +
		tdxImage("worker-fixed", workerDocument+"fixed: true\n", `"`+strings.Repeat("c4", 48)+`"`) + `]}`
	nodesV2 := `{"schema_version":"2","tee":"tdx","measurements":[` + tdxImage("worker-v2", workerDocument+"release: 2\n", "null") + `]}`
	// The argv holds characters encoding/json escapes, so a verifier that
	// re-encodes the allowlist instead of hashing its bytes fails.
	allowlistA := canonical(t, `{"schema":"c8s.allowlist/v1","workloads":{"web":{"label":"web","containers":[{"digest":"sha256:`+strings.Repeat("1", 64)+`","command":{"policy":"any"},"args":{"policy":"exact","argv":["--greeting=<hi> & bye"]}}]}}}`)
	allowlistB := canonical(t, `{"schema":"c8s.allowlist/v1","workloads":{"web":{"label":"web","containers":[{"digest":"sha256:`+strings.Repeat("2", 64)+`","command":{"policy":"any"},"args":{"policy":"any"}}]}}}`)
	routesA := []byte(`{"revision":1,"routes":[]}`)
	routesB := []byte(`{"revision":2,"routes":[]}`)

	genesis := cdschain.Genesis{
		Endpoints:    []string{"a:1", "b:1", "c:1"},
		Members:      []string{memberPEM, m1, m2},
		OperatorKeys: opPEM,
		CAKey:        caPEM,
		Accepted:     []cdschain.Build{taBuild},
		PolicyKeys:   policyPEM,
		Evidence: []cdschain.Evidence{
			{Slot: 0, Evidence: []byte("opaque evidence of slot 0")},
			{Slot: 1, Evidence: []byte("opaque evidence of slot 1")},
			{Slot: 2, Evidence: []byte("opaque evidence of slot 2")},
		},
	}
	b := &builder{t: t}
	b.add(sign(t, op, cdschain.Body{Cluster: cluster, Type: cdschain.TypeGenesis, Payload: mustJSON(t, genesis)}), "operator")
	b.add(sign(t, member, b.next(cdschain.TypeMember, cdschain.Member{Slot: 1, Key: joiner})), "member")
	prefix := b.state
	b.policy(policyKey, "policy", cdschain.TypePolicy, cdschain.Policy{Allowlist: allowlistA})
	b.add(sign(t, op, b.next(cdschain.TypeSecret, cdschain.Secret{Path: "/app/db", Sealed: &cdschain.Hash{1}})), "operator")
	b.policy(policyKey, "policy", cdschain.TypeRoutes, cdschain.Routes{Manifest: routesA})
	b.policy(policyKey, "policy", cdschain.TypeNodes, cdschain.Nodes{Nodes: nodes})
	b.policy(policyKey, "policy", cdschain.TypeAccepted, cdschain.Accepted{Accepted: []cdschain.Build{taBuild, nextBuild}})
	b.policy(policyKey, "policy", cdschain.TypePolicyKeys, cdschain.PolicyKeys{Keys: rotatedPEM})
	rotation := b.state
	b.policy(rotated, "rotated-policy", cdschain.TypePolicy, cdschain.Policy{Allowlist: allowlistB})
	b.add(sign(t, op, b.next(cdschain.TypeOperatorKeys, cdschain.OperatorKeys{Keys: opPEM})), "operator")
	b.policy(rotated, "rotated-policy", cdschain.TypeRoutes, cdschain.Routes{Manifest: routesB})
	b.policy(rotated, "rotated-policy", cdschain.TypeNodes, cdschain.Nodes{Nodes: nodesV2})

	pin, err := cdschain.NewPin(cluster, []byte(policyPEM))
	if err != nil {
		t.Fatal(err)
	}
	all := b.entries
	head := len(all) - 1
	whole := headOf(all, head)
	pages := []string{pageAt(t, cluster, whole, all[:5]), pageAt(t, cluster, whole, all[5:])}

	v := vectors{
		Format: vectorsFormat,
		Description: "Policy log vectors for c8s pkg/cdschain, written by TestVectors in pkg/cdschain with " + writeVectors + "=1. " +
			"Hashes and digests are lowercase hex, documents and launch files base64, times Unix seconds. A page is the exact JSON text a client parses. " +
			"An accepted entry's manifest names its own seq with an all-zero hash. " +
			"A page is {\"v\":1,\"cluster\":...,\"head\":{\"seq\":n,\"hash\":...},\"entries\":[...]}; its head is the head of the whole log the router holds, a hint: an invalid case with an empty error verifies.",
		ErrorCodes:    errorCodes,
		Cluster:       cluster,
		PolicyKeysPEM: policyPEM,
		Pin:           pin.String(),
		CAKeyPEM:      caPEM,
		Signers: map[string]string{
			"operator":       opPEM,
			"member":         memberPEM,
			"policy":         policyPEM,
			"rotated-policy": rotatedPEM,
		},
		Pages: pages,
		Head:  ref{Seq: uint64(head), Hash: all[head].Hash().String()},
	}
	for i, e := range all {
		body, err := e.Decode()
		if err != nil {
			t.Fatal(err)
		}
		ev := entryVector{Seq: body.Seq, Type: string(body.Type), Hash: e.Hash().String(), Signer: b.signers[i]}
		if body.Type.IsPolicy() {
			ev.Event = cdschain.EventLine(hashOf(e))
			v.Manifests = append(v.Manifests, manifestVector{Seq: body.Seq, Hash: ev.Hash, Type: ev.Type, Manifest: *body.Manifest})
		}
		v.Entries = append(v.Entries, ev)
	}
	l, err := cdschain.VerifyLog(pin, pagesOf(pages)...)
	if err != nil {
		t.Fatal(err)
	}
	for _, seq := range []uint64{0, 1, 2, 5, 6, 7, 9, 10, 11} {
		v.Documents = append(v.Documents, documentsAt(t, l, seq))
	}

	event := func(seq int) string { return cdschain.EventLine(hashOf(all[seq])) }
	at := func(seq int) *ref { r := ref{Seq: uint64(seq), Hash: all[seq].Hash().String()}; return &r }
	allowlistLine := sha256.Sum256(allowlistA)
	v.Journal = []journalVector{
		{Name: "three_positions", Lines: []string{event(2), event(5), event(8)}, Position: at(8)},
		{Name: "head", Lines: []string{event(11)}, Position: at(11)},
		{Name: "every_policy_entry", Lines: []string{event(2), event(4), event(5), event(6), event(7), event(8), event(10), event(11)}, Position: at(11)},
		{Name: "not_increasing", Lines: []string{event(5), event(2)}, Error: "journal_unmapped"},
		{Name: "repeated", Lines: []string{event(5), event(5)}, Error: "journal_unmapped"},
		{Name: "operator_entry", Lines: []string{event(2), event(3)}, Error: "journal_unmapped"},
		{Name: "genesis", Lines: []string{event(0)}, Error: "journal_unmapped"},
		{Name: "allowlist_digest", Lines: []string{"sha256:" + hex.EncodeToString(allowlistLine[:])}, Error: "journal_unmapped"},
		{Name: "entry_hash_not_event", Lines: []string{"sha256:" + all[2].Hash().String()}, Error: "journal_unmapped"},
		{Name: "empty", Lines: []string{}, Error: "journal_empty"},
	}
	seed := runtimemeasure.Seed([]byte(workerDocument))
	launchDigest := sha512.Sum384([]byte(workerDocument))
	rtmrLines := []string{event(2), event(5), event(8)}
	rtmr3 := runtimemeasure.FromDigestsSeeded(seed, rtmrLines)
	v.RTMR3 = rtmr3Vector{
		Image:            "worker",
		LaunchFileB64:    base64.StdEncoding.EncodeToString([]byte(workerDocument)),
		LaunchFileDigest: hex.EncodeToString(launchDigest[:]),
		Seed:             hex.EncodeToString(seed[:]),
		Lines:            rtmrLines,
		RTMR3:            hex.EncodeToString(rtmr3[:]),
		Position:         *at(8),
	}
	const now = 1_800_000_000
	v.Leaf = []leafVector{
		{Name: "one_minute", NotBefore: now - 10, NotAfter: now + 50, Now: now},
		{Name: "longer_than_a_minute", NotBefore: now - 10, NotAfter: now + 51, Now: now, Error: "leaf_invalid"},
		{Name: "ends_before_it_starts", NotBefore: now, NotAfter: now - 1, Now: now, Error: "leaf_invalid"},
		{Name: "starts_at_the_allowance", NotBefore: now + 300, NotAfter: now + 360, Now: now},
		{Name: "starts_past_the_allowance", NotBefore: now + 301, NotAfter: now + 361, Now: now, Error: "leaf_invalid"},
	}
	wrongHash := ref{Seq: 9, Hash: all[8].Hash().String()}
	v.Freshness = []freshnessVector{
		{Name: "at_head", Position: 11, Stamp: *at(11)},
		{Name: "stale", Position: 8, Stamp: *at(10), Error: "node_stale"},
		{Name: "stamp_after_newest_policy_entry", Position: 8, Stamp: *at(9)},
		{Name: "stamp_at_first_policy_entry", Position: 2, Stamp: *at(3)},
		{Name: "stamp_before_every_policy_entry", Position: 2, Stamp: *at(1), Error: "stamp_unknown"},
		{Name: "stamp_at_genesis", Position: 2, Stamp: *at(0), Error: "stamp_unknown"},
		{Name: "stamp_hash_unknown", Position: 11, Stamp: wrongHash, Error: "stamp_unknown"},
		{Name: "stamp_past_head", Position: 11, Stamp: ref{Seq: 12, Hash: all[11].Hash().String()}, Error: "stamp_unknown"},
	}
	hexSum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	v.State = []stateVector{
		{Name: "current", Position: 8, Stamp: *at(10), Allowlist: hexSum(allowlistB), Routes: hexSum(routesB)},
		{Name: "older_documents_in_range", Position: 4, Stamp: *at(4), Allowlist: hexSum(allowlistA), Routes: hexSum(routesA)},
		{Name: "allowlist_at_stamp_routes_from_position", Position: 8, Stamp: *at(4), Allowlist: hexSum(allowlistA), Routes: hexSum(routesA)},
		{Name: "allowlist_of_a_later_entry", Position: 2, Stamp: *at(4), Allowlist: hexSum(allowlistB), Routes: hexSum(routesB), Error: "state_mismatch"},
		{Name: "allowlist_before_stamp", Position: 8, Stamp: *at(9), Allowlist: hexSum(allowlistA), Routes: hexSum(routesB), Error: "state_mismatch"},
		{Name: "routes_before_position", Position: 10, Stamp: *at(10), Allowlist: hexSum(allowlistB), Routes: hexSum(routesA), Error: "state_mismatch"},
		{Name: "routes_window_starts_at_position", Position: 10, Stamp: *at(4), Allowlist: hexSum(allowlistA), Routes: hexSum(routesA), Error: "state_mismatch"},
		{Name: "allowlist_older_than_stamp", Position: 4, Stamp: *at(10), Allowlist: hexSum(allowlistA), Routes: hexSum(routesB), Error: "state_mismatch"},
		{Name: "unknown_routes", Position: 2, Stamp: *at(2), Allowlist: hexSum(allowlistA), Routes: hexSum([]byte("{}")), Error: "state_mismatch"},
		{Name: "stamp_before_every_policy_entry", Position: 2, Stamp: *at(1), Allowlist: hexSum(allowlistA), Routes: hexSum(routesA), Error: "stamp_unknown"},
	}
	v.Floor = []floorVector{
		{Name: "at_floor", Position: 8, Floor: *at(8)},
		{Name: "above_floor", Position: 10, Floor: *at(5)},
		{Name: "below_floor", Position: 5, Floor: *at(8), Error: "below_floor"},
		{Name: "floor_not_in_log", Position: 8, Floor: ref{Seq: 5, Hash: all[4].Hash().String()}, Error: "below_floor"},
		{Name: "floor_past_head", Position: 10, Floor: ref{Seq: 12, Hash: all[10].Hash().String()}, Error: "below_floor"},
	}
	image := func(name, launchFile string) nodeImageVector {
		digest := sha512.Sum384([]byte(launchFile))
		origin := runtimemeasure.Seed([]byte(launchFile))
		return nodeImageVector{
			Name:             name,
			TEE:              "tdx",
			LaunchFileB64:    base64.StdEncoding.EncodeToString([]byte(launchFile)),
			LaunchFileDigest: hex.EncodeToString(digest[:]),
			Origin:           hex.EncodeToString(origin[:]),
		}
	}
	v.NodeImages = []nodeImagesVector{
		{Name: "first_nodes_entry", Stamp: *at(5), Images: []nodeImageVector{image("worker", workerDocument)}},
		{Name: "nodes_before_stamp", Stamp: *at(10), Images: []nodeImageVector{image("worker", workerDocument)}},
		{Name: "second_nodes_entry", Stamp: *at(11), Images: []nodeImageVector{image("worker-v2", workerDocument+"release: 2\n")}},
		{Name: "no_nodes_entry", Stamp: *at(4), Error: "node_image_denied"},
		{Name: "stamp_before_every_policy_entry", Stamp: *at(1), Error: "stamp_unknown"},
	}
	v.NodeInForce = []nodeInForceVector{
		{Name: "in_force_at_position", Stamp: *at(10), Image: "worker", Position: 8},
		{Name: "replaced_after_position", Stamp: *at(11), Image: "worker-v2", Position: 10, Error: "node_image_denied"},
		{Name: "in_force_at_head", Stamp: *at(11), Image: "worker-v2", Position: 11},
		{Name: "before_every_nodes_entry", Stamp: *at(10), Image: "worker", Position: 4, Error: "node_image_denied"},
	}
	v.Unproven = []unprovenVector{
		{Name: "not_opted_in", Stamp: *at(9), Error: "position_unproven"},
		{Name: "opted_in", Stamp: *at(9), OptedIn: true, Position: at(8)},
		{Name: "opted_in_stamp_before_every_policy_entry", Stamp: *at(1), OptedIn: true, Error: "stamp_unknown"},
	}

	v.Invalid = invalidCases(t, invalidInputs{
		cluster:    cluster,
		pin:        pin,
		all:        all,
		prefix:     prefix,
		rotation:   rotation,
		op:         op,
		opPEM:      opPEM,
		policyKey:  policyKey,
		policyPEM:  policyPEM,
		rotatedPEM: rotatedPEM,
		p384PEM:    p384PEM,
		genesis:    genesis,
		allowlist:  allowlistA,
	})
	return v
}

type invalidInputs struct {
	cluster             string
	pin                 cdschain.Pin
	all                 []cdschain.Entry
	prefix, rotation    *cdschain.State
	op, policyKey       *ecdsa.PrivateKey
	opPEM, policyPEM    string
	rotatedPEM, p384PEM string
	genesis             cdschain.Genesis
	allowlist           json.RawMessage
}

func invalidCases(t *testing.T, in invalidInputs) []invalidVector {
	t.Helper()
	log := func(entries ...cdschain.Entry) []string { return []string{page(t, in.cluster, entries)} }
	pin := in.pin.String()
	all := in.all
	// after returns the entries up to s's head followed by e.
	after := func(s *cdschain.State, e cdschain.Entry) []string {
		return log(append(slices.Clone(all[:s.Head.Seq+1]), e)...)
	}
	// policy is a valid policy entry after prefix, decoded for editing.
	policy, err := in.prefix.SignPolicy(in.policyKey, cdschain.TypePolicy, mustJSON(t, cdschain.Policy{Allowlist: in.allowlist}))
	if err != nil {
		t.Fatal(err)
	}
	body, err := policy.Decode()
	if err != nil {
		t.Fatal(err)
	}
	edit := func(change func(*cdschain.Body)) cdschain.Body {
		c := body
		m := *c.Manifest
		c.Manifest = &m
		change(&c)
		return c
	}
	raw := func(old, replacement string) cdschain.Entry {
		edited := strings.Replace(string(policy.Body), old, replacement, 1)
		if edited == string(policy.Body) {
			t.Fatalf("%q is not in the policy body", old)
		}
		return signRaw(t, in.policyKey, edited)
	}
	legacy := in.genesis
	legacy.PolicyKeys, legacy.Evidence = "", nil
	legacyGenesis := sign(t, in.op, cdschain.Body{Cluster: in.cluster, Type: cdschain.TypeGenesis, Payload: mustJSON(t, legacy)})
	legacyState, err := cdschain.VerifyGenesis(legacyGenesis)
	if err != nil {
		t.Fatal(err)
	}
	legacyPolicy := sign(t, in.op, cdschain.Body{Cluster: in.cluster, Seq: 1, Prev: legacyState.Head.Hash, Type: cdschain.TypePolicy, Payload: mustJSON(t, cdschain.Policy{Allowlist: in.allowlist})})
	p384Genesis := in.genesis
	p384Genesis.PolicyKeys = in.p384PEM
	p384Keys, err := operatorauth.ParsePublicKeysPEM([]byte(in.p384PEM))
	if err != nil {
		t.Fatal(err)
	}
	p384Digest, err := keyset.Digest("c8s-policy-key-set-v1\x00", p384Keys)
	if err != nil {
		t.Fatal(err)
	}
	p384Pin := cdschain.Pin{Cluster: in.cluster, Digest: p384Digest}
	rotatedKeys, err := cdschain.ParseKeys([]byte(in.rotatedPEM))
	if err != nil {
		t.Fatal(err)
	}
	rotatedDigest, err := cdschain.KeySetDigest(rotatedKeys)
	if err != nil {
		t.Fatal(err)
	}
	retired := sign(t, in.policyKey, cdschain.Body{
		Cluster: in.cluster, Seq: in.rotation.Head.Seq + 1, Prev: in.rotation.Head.Hash, Type: cdschain.TypePolicy,
		Manifest: func() *cdschain.Manifest {
			m := in.rotation.Manifest.Manifest
			m.Allowlist = "sha256:" + hex.EncodeToString(func() []byte { s := sha256.Sum256(in.allowlist); return s[:] }())
			m.PolicyKeys = "sha256:" + hex.EncodeToString(rotatedDigest[:])
			return &m
		}(),
		Payload: mustJSON(t, cdschain.Policy{Allowlist: in.allowlist}),
	})
	accepted, err := in.prefix.SignPolicy(in.policyKey, cdschain.TypeAccepted, mustJSON(t, cdschain.Accepted{Accepted: in.genesis.Accepted}))
	if err != nil {
		t.Fatal(err)
	}
	acceptedBody, err := accepted.Decode()
	if err != nil {
		t.Fatal(err)
	}
	acceptedBody.Manifest.Accepted = "0:" + all[0].Hash().String()
	secret := sign(t, in.op, cdschain.Body{Cluster: in.cluster, Seq: 2, Prev: all[1].Hash(), Type: cdschain.TypeSecret, Manifest: body.Manifest, Payload: mustJSON(t, cdschain.Secret{Path: "/app/db", Sealed: &cdschain.Hash{1}})})
	valid := []string{page(t, in.cluster, all)}
	// genesisLog is a genesis with body and a valid policy entry after it, so
	// the genesis alone decides whether the log verifies.
	genesisLog := func(body string) []string {
		g := signRaw(t, in.op, body)
		m := cdschain.Documents{Allowlist: in.allowlist, Accepted: cdschain.Ref{Hash: hashOf(g)}, PolicyKeys: in.pin.Digest}.Manifest()
		return log(g, sign(t, in.policyKey, cdschain.Body{Cluster: in.cluster, Seq: 1, Prev: g.Hash(), Type: cdschain.TypePolicy, Manifest: &m, Payload: mustJSON(t, cdschain.Policy{Allowlist: in.allowlist})}))
	}
	genesisBody := func(g cdschain.Genesis) string {
		return string(mustJSON(t, cdschain.Body{V: 1, Cluster: in.cluster, Type: cdschain.TypeGenesis, Payload: mustJSON(t, g)}))
	}
	if pages := genesisLog(genesisBody(in.genesis)); !replicaAccepts(pageEntries(t, pages)) {
		t.Fatal("cdschain refuses the genesis log")
	} else if _, err := cdschain.VerifyLog(in.pin, pagesOf(pages)...); err != nil {
		t.Fatalf("Verify(genesis log) = %v", err)
	}
	withCAKey := func(caKey string) []string {
		g := in.genesis
		g.CAKey = caKey
		return genesisLog(genesisBody(g))
	}
	zeroPrev := `"prev":"` + strings.Repeat("0", 64) + `"`
	genesisEdit := func(old, replacement string) []string {
		body := genesisBody(in.genesis)
		if !strings.Contains(body, old) {
			t.Fatalf("%q is not in the genesis body", old)
		}
		return genesisLog(strings.Replace(body, old, replacement, 1))
	}
	spaced := func(e cdschain.Entry) cdschain.Entry { e.Sig = " " + e.Sig; return e }
	routes, err := in.prefix.SignPolicy(in.policyKey, cdschain.TypeRoutes, mustJSON(t, cdschain.Routes{Manifest: []byte("A")}))
	if err != nil {
		t.Fatal(err)
	}
	resign := func(e cdschain.Entry, old, replacement string) cdschain.Entry {
		edited := strings.Replace(string(e.Body), old, replacement, 1)
		if edited == string(e.Body) {
			t.Fatalf("%q is not in %s", old, e.Body)
		}
		return signRaw(t, in.policyKey, edited)
	}
	spacedOperatorEntry := slices.Clone(all)
	spacedOperatorEntry[3] = spaced(all[3])
	text := string(policy.Body)
	start, end := strings.Index(text, `"manifest":`), strings.Index(text, `,"payload":`)
	nullManifest := signRaw(t, in.policyKey, text[:start]+`"manifest":null`+text[end:])

	// A router's copy of the log can lag the entries it serves no further.
	stale := headOf(all, 4)
	return []invalidVector{
		{Name: "stale_head_hint", Pin: pin, Pages: []string{pageAt(t, in.cluster, stale, all[:5]), pageAt(t, in.cluster, stale, all[5:])}, ReplicaAccepts: true},
		{Name: "wrong_pin", Pin: in.cluster + ":" + strings.Repeat("ab", 32), Pages: valid, Error: "wrong_pin", ReplicaAccepts: true},
		{Name: "wrong_cluster", Pin: "other:" + pin[len(in.cluster)+1:], Pages: valid, Error: "log_invalid", ReplicaAccepts: true},
		{Name: "no_policy_role", Pin: pin, Pages: log(legacyGenesis, legacyPolicy), Error: "no_policy_role", ReplicaAccepts: true},
		{Name: "no_policy_entry", Pin: pin, Pages: log(all[0], all[1]), Error: "log_invalid", ReplicaAccepts: true},
		{Name: "empty_log", Pin: pin, Pages: log(), Error: "log_unavailable"},
		{Name: "broken_prev", Pin: pin, Pages: after(in.prefix, sign(t, in.policyKey, edit(func(b *cdschain.Body) { b.Prev = all[0].Hash() }))), Error: "log_invalid"},
		{Name: "seq_skipped", Pin: pin, Pages: after(in.prefix, sign(t, in.policyKey, edit(func(b *cdschain.Body) { b.Seq = 3 }))), Error: "log_invalid"},
		{Name: "policy_signed_by_operator_key", Pin: pin, Pages: after(in.prefix, sign(t, in.op, body)), Error: "log_invalid"},
		{Name: "policy_signed_by_retired_policy_key", Pin: pin, Pages: after(in.rotation, retired), Error: "log_invalid"},
		{Name: "manifest_mismatch", Pin: pin, Pages: after(in.prefix, sign(t, in.policyKey, edit(func(b *cdschain.Body) { b.Manifest.Routes = b.Manifest.Allowlist }))), Error: "log_invalid"},
		{Name: "accepted_entry_names_older_builds", Pin: pin, Pages: after(in.prefix, sign(t, in.policyKey, acceptedBody)), Error: "log_invalid"},
		{Name: "missing_manifest", Pin: pin, Pages: after(in.prefix, sign(t, in.policyKey, edit(func(b *cdschain.Body) { b.Manifest = nil }))), Error: "log_invalid"},
		{Name: "null_manifest", Pin: pin, Pages: after(in.prefix, nullManifest), Error: "log_invalid"},
		{Name: "manifest_on_operator_entry", Pin: pin, Pages: after(in.prefix, secret), Error: "log_invalid"},
		{Name: "unknown_type", Pin: pin, Pages: after(in.prefix, sign(t, in.policyKey, edit(func(b *cdschain.Body) { b.Type = "raise-floor" }))), Error: "log_invalid"},
		{Name: "unknown_body_field", Pin: pin, Pages: after(in.prefix, raw(`"payload":`, `"x":1,"payload":`)), Error: "log_invalid"},
		{Name: "body_member_in_another_case", Pin: pin, Pages: after(in.prefix, raw(`"cluster":`, `"Cluster":`)), Error: "log_invalid"},
		{Name: "manifest_member_in_another_case", Pin: pin, Pages: after(in.prefix, raw(`"policy_keys":`, `"Policy_keys":`)), Error: "log_invalid"},
		{Name: "duplicate_body_member", Pin: pin, Pages: after(in.prefix, raw(`"v":1,`, `"v":1,"v":1,`)), Error: "log_invalid"},
		{Name: "p384_policy_key", Pin: p384Pin.String(), Pages: log(sign(t, in.op, cdschain.Body{Cluster: in.cluster, Type: cdschain.TypeGenesis, Payload: mustJSON(t, p384Genesis)})), Error: "log_invalid"},
		{Name: "policy_sig_after_a_space", Pin: pin, Pages: after(in.prefix, spaced(policy)), Error: "log_invalid"},
		{Name: "operator_sig_after_a_space", Pin: pin, Pages: log(spacedOperatorEntry...), Error: "log_invalid"},
		{Name: "genesis_sig_after_a_space", Pin: pin, Pages: log(append([]cdschain.Entry{spaced(all[0])}, all[1:3]...)...), Error: "log_invalid"},
		{Name: "route_manifest_padding_bits", Pin: pin, Pages: after(in.prefix, resign(routes, `"QQ=="`, `"QR=="`)), Error: "log_invalid"},
		{Name: "build_member_in_another_case", Pin: pin, Pages: after(in.prefix, resign(accepted, `"version":`, `"Version":`)), Error: "log_invalid"},
		{Name: "genesis_build_member_in_another_case", Pin: pin, Pages: genesisEdit(`"version":`, `"Version":`), Error: "log_invalid"},
		{Name: "genesis_without_prev", Pin: pin, Pages: genesisEdit(zeroPrev+",", ""), Error: "log_invalid"},
		{Name: "genesis_null_prev", Pin: pin, Pages: genesisEdit(zeroPrev, `"prev":null`), Error: "log_invalid"},
		{Name: "ca_key_after_text", Pin: pin, Pages: withCAKey("mesh CA\n" + in.genesis.CAKey), Error: "log_invalid"},
		{Name: "ca_key_beside_another_block", Pin: pin, Pages: withCAKey(in.genesis.CAKey + "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), Error: "log_invalid"},
		{Name: "ca_key_after_a_malformed_begin_line", Pin: pin, Pages: withCAKey("-----BEGIN junk\n" + in.genesis.CAKey), Error: "log_invalid"},
		{Name: "page_trailing_data", Pin: pin, Pages: []string{valid[0] + "{}"}, Error: "log_invalid", ReplicaAccepts: true},
		{Name: "page_duplicate_member", Pin: pin, Pages: []string{strings.Replace(valid[0], `"v":1,`, `"v":1,"v":1,`, 1)}, Error: "log_invalid", ReplicaAccepts: true},
		{Name: "page_member_in_another_case", Pin: pin, Pages: []string{strings.Replace(valid[0], `"entries":`, `"Entries":`, 1)}, Error: "log_invalid", ReplicaAccepts: true},
		{Name: "page_other_version", Pin: pin, Pages: []string{strings.Replace(valid[0], `"v":1,`, `"v":2,`, 1)}, Error: "log_invalid", ReplicaAccepts: true},
		{Name: "page_of_another_cluster", Pin: pin, Pages: []string{page(t, "other", all)}, Error: "log_invalid", ReplicaAccepts: true},
		{Name: "page_null_entries", Pin: pin, Pages: []string{valid[0], strings.Replace(pageAt(t, in.cluster, headOf(all, len(all)-1), nil), `"entries":[]`, `"entries":null`, 1)}, Error: "log_invalid", ReplicaAccepts: true},
		{Name: "page_head_with_version_and_cluster", Pin: pin, Pages: []string{strings.Replace(valid[0], `"head":{`, `"head":{"v":1,"cluster":"`+in.cluster+`",`, 1)}, Error: "log_invalid", ReplicaAccepts: true},
	}
}
