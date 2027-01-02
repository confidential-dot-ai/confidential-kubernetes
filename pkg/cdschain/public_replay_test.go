package cdschain

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// Bump with specCommit: re-copy authorization.json from test-vectors/, then update this constant.
const authorizationVectorsSHA256 = "e1cc1619ee1d2c56c150800a9a1e9a086e051128df1ebb65e597096e80076bfd"

type authorizationVector struct {
	Name  string `json:"name"`
	Input struct {
		MeasuredTA     []string `json:"measured_ta"`
		MeasuredWorker []string `json:"measured_worker"`
		AttestedHead   struct {
			Seq  uint64 `json:"seq"`
			Hash string `json:"hash"`
		} `json:"attested_head"`
		Entries []authorizationEntry `json:"entries"`
	} `json:"input"`
	Expected struct {
		Accepted bool     `json:"accepted"`
		Trace    []string `json:"trace"`
	} `json:"expected"`
}

type authorizationEntry struct {
	Hash       string  `json:"hash"`
	VerifiedBy *string `json:"verified_by"`
	Body       struct {
		Type         string   `json:"type"`
		Seq          int      `json:"seq"`
		Prev         string   `json:"prev"`
		OperatorKeys []string `json:"operator_keys"`
		Keys         []string `json:"keys"`
	} `json:"body"`
}

type chainLink struct {
	signer    *ecdsa.PrivateKey
	entryType string
	payload   object
	edit      func(object)
}

// vectorKeys holds one generated P-256 key per synthetic signer label.
type vectorKeys map[string]*ecdsa.PrivateKey

func (k vectorKeys) of(t *testing.T, labels ...string) []*ecdsa.PrivateKey {
	var keys []*ecdsa.PrivateKey
	for _, label := range labels {
		if k[label] == nil {
			k[label] = p256Key(t)
		}
		keys = append(keys, k[label])
	}
	return keys
}

func TestAuthorizationVectors(t *testing.T) {
	for _, tc := range readSpecVectors[authorizationVector](t, "authorization.json", authorizationVectorsSHA256) {
		t.Run(tc.Name, func(t *testing.T) {
			keys := vectorKeys{}
			entries, hashes := vectorChain(t, keys, tc.Input.Entries)
			anchors := AnchorKeys{TA: publicOf(keys.of(t, tc.Input.MeasuredTA...)), Worker: publicOf(keys.of(t, tc.Input.MeasuredWorker...))}
			head := PublicHead{Seq: tc.Input.AttestedHead.Seq, Hash: hashes[tc.Input.AttestedHead.Hash]}
			var trace []string
			_, err := replayPublic(entries, anchors, head, tracedSteps(entries, &trace))
			if (err == nil) != tc.Expected.Accepted {
				t.Fatalf("accepted = %t, want %t", err == nil, tc.Expected.Accepted)
			}
			if !slices.Equal(trace, tc.Expected.Trace) {
				t.Fatalf("trace of %d steps differs from the vector's %d", len(trace), len(tc.Expected.Trace))
			}
		})
	}
}

// vectorChain signs a real entry for each projected one, by a fresh key when no key verifies it, and maps hash
// labels to real entry hashes and genesis's prev label to the zero hash.
func vectorChain(t *testing.T, keys vectorKeys, projected []authorizationEntry) ([]Envelope, map[string]Hash) {
	hashes := map[string]Hash{projected[0].Body.Prev: {}}
	var entries []Envelope
	for _, e := range projected {
		prev, ok := hashes[e.Body.Prev]
		if !ok {
			t.Fatal("prev names no earlier entry")
		}
		signer := p256Key(t)
		if e.VerifiedBy != nil {
			signer = keys.of(t, *e.VerifiedBy)[0]
		}
		body := publicEntryBody(e.Body.Seq, prev.String(), e.Body.Type, vectorPayload(t, keys, e))
		entry := signedStoredEntry(t, Public, signer, mustCanonical(t, body))
		hashes[e.Hash] = entry.Hash(Public)
		entries = append(entries, entry)
	}
	return entries, hashes
}

func vectorPayload(t *testing.T, keys vectorKeys, e authorizationEntry) object {
	switch e.Body.Type {
	case "genesis":
		return genesisPayload(pemsOf(t, keys.of(t, e.Body.OperatorKeys...)...), keyPEM(t, p256Key(t)))
	case "operator_keys":
		return object{"keys": pemsOf(t, keys.of(t, e.Body.Keys...)...)}
	case "nodes":
		return object{"pools": []any{}}
	}
	t.Fatal("unexpected projected entry type")
	return nil
}

// tracedSteps records verify:N and parse:N around the real steps, finding N by the body bytes of entries[N].
func tracedSteps(entries []Envelope, trace *[]string) publicSteps {
	index := func(body []byte) int {
		return slices.IndexFunc(entries, func(e Envelope) bool { return bytes.Equal(e.body, body) })
	}
	return publicSteps{
		verify: func(entry Envelope, side Side, keys []*ecdsa.PublicKey) (SignedBody, error) {
			*trace = append(*trace, fmt.Sprintf("verify:%d", index(entry.body)))
			return entry.VerifySignature(side, keys)
		},
		parse: func(body SignedBody) (PublicEntry, error) {
			*trace = append(*trace, fmt.Sprintf("parse:%d", index(body.raw)))
			return ParsePublicEntry(body)
		},
	}
}

func TestReplayPublicRoundTrip(t *testing.T) {
	a, b, c, d := p256Key(t), p256Key(t), p256Key(t), p256Key(t)
	caPEM := p384PEM(t)
	links := []chainLink{
		link(a, "genesis", genesisPayload(pemsOf(t, a, d), caPEM)),
		link(a, "accepted_ta", object{"builds": []any{snpTABuild(), taBuild()}}),
		link(a, "nodes", object{"pools": []any{workerPool()}}),
		link(d, "nodes", object{"pools": []any{}}),
		link(a, "allowlist_digest", object{"sha256": allowlistSHA256, "manifest_ref": manifestRef(allowlistRefWant)}),
		link(a, "routes", routesDocument()),
		link(d, "operator_keys", object{"keys": pemsOf(t, b, c)}),
	}
	anchors := AnchorKeys{TA: publicOf([]*ecdsa.PrivateKey{d, a})}
	entries, head := signedChain(t, links...)
	state, err := ReplayPublic(entries, anchors, head)
	if err != nil {
		t.Fatal(err)
	}
	wantCA, err := ParseKey(caPEM)
	if err != nil || state.Head != head || state.Genesis != entries[0].Hash(Public) || !state.CAPublicKey.Equal(wantCA) || state.ReplicaSlots != 3 {
		t.Fatal("state does not name the head, genesis, P-384 CA key and replica slots")
	}
	if !slices.Equal(state.TAHistory, []TABuild{state.AcceptedTA[1], state.AcceptedTA[0]}) || len(state.Pools) != 0 || state.Allowlist.ManifestRef != allowlistRefWant || !bytes.Equal(state.Routes, mustCanonical(t, routesDocument())) {
		t.Fatal("state does not hold the TA history in first-accepted order and the latest pools, allowlist digest and routes")
	}
	outgoing := []OperatorKey{{PEM: keyPEM(t, a), Key: &a.PublicKey}, {PEM: keyPEM(t, d), Key: &d.PublicKey}}
	rotated := []OperatorKey{{PEM: keyPEM(t, b), Key: &b.PublicKey}, {PEM: keyPEM(t, c), Key: &c.PublicKey}}
	if !slices.EqualFunc(state.PreHeadKeys, outgoing, isSameOperatorKey) || !slices.EqualFunc(state.ActiveKeys, rotated, isSameOperatorKey) || state.HeadSigner.PEM != keyPEM(t, d) {
		t.Fatal("state does not name the outgoing keys as pre-head keys, the rotated keys as active and d as head signer")
	}
	if _, err := ReplayPublic(entries, AnchorKeys{TA: anchors.TA, Worker: []*ecdsa.PublicKey{nil}}, head); err == nil {
		t.Fatal("ReplayPublic accepted a worker anchor holding a nil key")
	}
	if genesis, err := ReplayPublic(entries[:1], anchors, PublicHead{Hash: state.Genesis}); err != nil || !slices.EqualFunc(genesis.PreHeadKeys, outgoing, isSameOperatorKey) || genesis.HeadSigner.PEM != keyPEM(t, a) {
		t.Fatal("a genesis head does not name its operator keys as pre-head keys and its first key as head signer")
	}
	entries, head = signedChain(t, append(links, emptyNodes(a, nil))...)
	if _, err := ReplayPublic(entries, anchors, head); err == nil {
		t.Fatal("ReplayPublic accepted an entry signed by a removed key")
	}
}

func TestNextExtendsTheChain(t *testing.T) {
	a, b, c := p256Key(t), p256Key(t), p256Key(t)
	entries, _ := signedChain(t,
		link(a, "genesis", genesisPayload(pemsOf(t, a, b), keyPEM(t, p256Key(t)))),
		link(b, "operator_keys", object{"keys": pemsOf(t, b, c)}),
		emptyNodes(b, nil),
	)
	genesis, err := ReplayPublic(entries[:1], AnchorKeys{TA: publicOf([]*ecdsa.PrivateKey{a, b})}, PublicHead{Hash: entries[0].Hash(Public)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := genesis.Next(entries[2]); !errors.Is(err, ErrNotNext) {
		t.Fatalf("Next of an entry that skips a seq = %v, want ErrNotNext", err)
	}
	next, err := genesis.Next(entries[1])
	if err != nil {
		t.Fatal(err)
	}
	if next.Head != (PublicHead{Seq: 1, Hash: entries[1].Hash(Public)}) || next.Prev != entries[0].Hash(Public) {
		t.Fatal("Next does not name the new head and its prev")
	}
	if next.HeadSigner.PEM != keyPEM(t, b) {
		t.Fatal("Next does not name the second active key as head signer")
	}
	if genesis.Head.Seq != 0 {
		t.Fatal("Next changed the state it extends")
	}
	history, err := PublicHistory{}.Extend(genesis)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := history.Extend(next); err != nil {
		t.Fatalf("Extend of the state after Next = %v", err)
	}
	if _, err := next.Next(entries[1]); !errors.Is(err, ErrNotNext) {
		t.Fatalf("Next of the head entry again = %v, want ErrNotNext", err)
	}
	after, err := next.Next(entries[2])
	if err != nil {
		t.Fatal(err)
	}
	if after.PreHeadKeys[1].PEM != keyPEM(t, c) || after.HeadSigner.PEM != keyPEM(t, b) {
		t.Fatal("Next after a rotation does not name the rotated keys as pre-head keys and their signer")
	}
}

func TestNextRefusesAnInvalidEntry(t *testing.T) {
	a := p256Key(t)
	genesisLink := link(a, "genesis", genesisPayload(pemsOf(t, a), keyPEM(t, p256Key(t))))
	unsigned, _ := signedChain(t, genesisLink, emptyNodes(p256Key(t), nil))
	ipBackend := routesDocument()
	ipBackend["routes"] = []any{
		object{
			"host":  "app.example.com",
			"match": "prefix",
			"path":  "/" + inputCanary,
			"backend": object{
				"workload": "10.0.0.1",
				"port":     8080,
			},
		},
	}
	badRoutes, _ := signedChain(t, genesisLink, link(a, "routes", ipBackend))
	genesis := replayedTo(t, a, unsigned[:1])
	for name, entry := range map[string]Envelope{
		"entry signed by no active key": unsigned[1],
		"routes with an IP backend":     badRoutes[1],
	} {
		t.Run(name, func(t *testing.T) {
			_, err := genesis.Next(entry)
			if err == nil || errors.Is(err, ErrNotNext) || strings.Contains(err.Error(), inputCanary) {
				t.Fatalf("Next error = %v, want a refusal other than ErrNotNext that does not quote input", err)
			}
		})
	}
}

func TestRoutesRevisionRises(t *testing.T) {
	a := p256Key(t)
	routesAt := func(revision int) chainLink {
		document := routesDocument()
		document["revision"] = revision
		return link(a, "routes", document)
	}
	genesis := link(a, "genesis", genesisPayload(pemsOf(t, a), keyPEM(t, p256Key(t))))
	for revision, want := range map[int]error{
		1: ErrRoutesRevision,
		2: ErrRoutesRevision,
		3: nil,
	} {
		entries, head := signedChain(t, genesis, routesAt(2), routesAt(revision))
		_, nextErr := replayedTo(t, a, entries[:2]).Next(entries[2])
		_, replayErr := ReplayPublic(entries, AnchorKeys{TA: publicOf([]*ecdsa.PrivateKey{a})}, head)
		if !errors.Is(nextErr, want) || !errors.Is(replayErr, want) {
			t.Fatalf("revision %d after 2: Next = %v, ReplayPublic = %v, want %v", revision, nextErr, replayErr, want)
		}
	}
}

func replayedTo(t *testing.T, signer *ecdsa.PrivateKey, entries []Envelope) PublicState {
	head := PublicHead{Seq: uint64(len(entries) - 1), Hash: entries[len(entries)-1].Hash(Public)}
	state, err := ReplayPublic(entries, AnchorKeys{TA: publicOf([]*ecdsa.PrivateKey{signer})}, head)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// routesDocument is a minimal valid c8s.routes/v2 document.
func routesDocument() object {
	return object{
		"schema":          "c8s.routes/v2",
		"revision":        1,
		"not_before":      "2026-01-01T00:00:00Z",
		"max_age_seconds": 300,
		"front_door": object{
			"hostnames": []any{"app.example.com"},
		},
		"routes": []any{},
	}
}

func TestReplayPublicRefuses(t *testing.T) {
	a, b := p256Key(t), p256Key(t)
	genesis := func(signer *ecdsa.PrivateKey, caPEM string) chainLink {
		return link(signer, "genesis", genesisPayload(pemsOf(t, a, b), caPEM))
	}
	valid := genesis(a, keyPEM(t, p256Key(t)))
	cases := map[string][]chainLink{
		"no genesis":                          {},
		"genesis signed by its second key":    {genesis(b, keyPEM(t, p256Key(t)))},
		"genesis CA key not a key":            {genesis(a, caKeyPEM)},
		"one key as LF and CRLF PEM text":     {valid, link(a, "operator_keys", object{"keys": []any{keyPEM(t, b), strings.ReplaceAll(keyPEM(t, b), "\n", "\r\n")}})},
		"rotation to a key that is not P-256": {valid, link(a, "operator_keys", object{"keys": []any{p384PEM(t)}})},
		"entry of another cluster":            {valid, emptyNodes(a, func(o object) { o["cluster"] = "other" })},
		"entry skipping a seq":                {valid, emptyNodes(a, func(o object) { o["seq"] = 2 })},
	}
	for name, links := range cases {
		t.Run(name, func(t *testing.T) {
			entries, head := signedChain(t, links...)
			_, err := ReplayPublic(entries, AnchorKeys{TA: publicOf([]*ecdsa.PrivateKey{a, b})}, head)
			if err == nil || strings.Contains(err.Error(), inputCanary) {
				t.Fatalf("ReplayPublic error = %v, want a refusal that does not quote input", err)
			}
		})
	}
}

// signedChain signs each link as the public entry after the ones before it, genesis with a zero prev, and returns the tip.
func signedChain(t *testing.T, links ...chainLink) ([]Envelope, PublicHead) {
	var entries []Envelope
	var head PublicHead
	for seq, link := range links {
		body := publicEntryBody(seq, head.Hash.String(), link.entryType, link.payload)
		if link.edit != nil {
			link.edit(body)
		}
		entry := signedStoredEntry(t, Public, link.signer, mustCanonical(t, body))
		head = PublicHead{Seq: uint64(body["seq"].(int)), Hash: entry.Hash(Public)}
		entries = append(entries, entry)
	}
	return entries, head
}

func isSameOperatorKey(x, y OperatorKey) bool { return x.PEM == y.PEM && x.Key.Equal(y.Key) }

func link(signer *ecdsa.PrivateKey, entryType string, payload object) chainLink {
	return chainLink{
		signer:    signer,
		entryType: entryType,
		payload:   payload,
	}
}

func emptyNodes(signer *ecdsa.PrivateKey, edit func(object)) chainLink {
	nodes := link(signer, "nodes", object{"pools": []any{}})
	nodes.edit = edit
	return nodes
}

func genesisPayload(operatorKeys []any, caPEM string) object {
	return object{"operator_keys": operatorKeys, "ca_pubkey_pem": caPEM, "accepted_ta": []any{taBuild()}, "replica_slots": 3}
}

func publicOf(keys []*ecdsa.PrivateKey) []*ecdsa.PublicKey {
	var public []*ecdsa.PublicKey
	for _, key := range keys {
		public = append(public, &key.PublicKey)
	}
	return public
}

func pemsOf(t *testing.T, keys ...*ecdsa.PrivateKey) []any {
	var pems []any
	for _, key := range keys {
		pems = append(pems, publicKeyPEM(t, &key.PublicKey))
	}
	return pems
}

func keyPEM(t *testing.T, key *ecdsa.PrivateKey) string { return publicKeyPEM(t, &key.PublicKey) }

func mustCanonical(t *testing.T, body object) []byte {
	raw, err := jcs.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
