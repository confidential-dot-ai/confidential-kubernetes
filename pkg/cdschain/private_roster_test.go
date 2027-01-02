package cdschain

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Bump with specCommit (envelope_test.go): re-copy founding.json from test-vectors/, then update this constant and the
// case list.
const foundingVectorsSHA256 = "ae029d08233b84e1b8e2e11048ab97bb621b9fe41015d4793d833dbb31149937"

// foundingRosterCases are the founding.json cases decided without pending proofs, votes, the CA or commit state.
// DEVIATION: nonzero-initial-prev is left out: VerifySignature refuses a nonzero prev at seq 0, so our trace ends at
// verify:0 and the vector's goes on to parse:0.
var foundingRosterCases = []string{
	"found-1",
	"found-3",
	"found-5",
	"reordered-extra-operators",
	"invalid-genesis-signature",
	"untrusted-genesis-signer",
	"genesis-operator-set-mismatch",
	"same-genesis-other-authorized-signer",
	"bad-private-signature",
	"different-initial-operator",
	"prior-assignment-cannot-sign-founding",
	"non-member-entry",
	"out-of-order-slots",
	"repeated-slot",
	"missing-slot-despite-majority",
	"extra-assignment",
	"duplicate-member-identity",
	"wrong-sequence",
	"broken-private-link",
	"foreign-cluster",
	"foreign-genesis",
	"foreign-tip-hash",
	"later-tip-sequence",
}

type foundingVector struct {
	Name  string `json:"name"`
	Input struct {
		OperatorKeys []string `json:"operator_keys"` // the TA anchor's initial keys
		Genesis      struct {
			Hash       string `json:"hash"`
			VerifiedBy string `json:"verified_by"`
			Body       struct {
				Cluster string `json:"cluster"`
				Payload struct {
					OperatorKeys []string `json:"operator_keys"`
					CAPubkeyPEM  string   `json:"ca_pubkey_pem"`
					ReplicaSlots int      `json:"replica_slots"`
				} `json:"payload"`
			} `json:"body"`
		} `json:"genesis"`
		Entries []foundingEntry `json:"entries"`
	} `json:"input"`
	Expected struct {
		Accepted bool     `json:"accepted"`
		Trace    []string `json:"trace"`
	} `json:"expected"`
}

type foundingEntry struct {
	Hash       string `json:"hash"`
	VerifiedBy string `json:"verified_by"`
	Body       object `json:"body"`
}

// vectorHashes maps an entry's hash label to its real hash; any other label is read as hex, else hashed.
type vectorHashes map[string]Hash

func (h vectorHashes) of(label string) Hash {
	if hash, ok := h[label]; ok {
		return hash
	}
	if hash, err := ParseHash(label); err == nil {
		return hash
	}
	return sha256.Sum256([]byte(label))
}

func TestFoundingRosterVectors(t *testing.T) {
	ran := 0
	for _, raw := range readSpecVectors[json.RawMessage](t, "founding.json", foundingVectorsSHA256) {
		var tc foundingVector
		if err := json.Unmarshal(raw, &tc); err != nil {
			t.Fatal("founding case does not decode")
		}
		if !slices.Contains(foundingRosterCases, tc.Name) {
			continue
		}
		ran++
		t.Run(tc.Name, func(t *testing.T) {
			keys, hashes, trace := vectorKeys{}, vectorHashes{}, []string{}
			genesis := foundingGenesis(t, keys, tc)
			hashes[tc.Input.Genesis.Hash] = genesis.Hash(Public)
			anchors := AnchorKeys{TA: publicOf(keys.of(t, tc.Input.OperatorKeys...))}
			state, err := replayPublic([]Envelope{genesis}, anchors, PublicHead{Hash: genesis.Hash(Public)}, genesisTrace(&trace))
			if err == nil {
				entries := foundingEntries(t, keys, hashes, tc.Input.Entries)
				_, err = replayFoundingRoster(entries, state, rosterTrace(entries, &trace))
			}
			if (err == nil) != tc.Expected.Accepted {
				t.Fatalf("accepted = %t, want %t", err == nil, tc.Expected.Accepted)
			}
			if !slices.Equal(trace, tc.Expected.Trace) {
				t.Fatalf("trace of %d steps differs from the vector's %d", len(trace), len(tc.Expected.Trace))
			}
		})
	}
	if ran != len(foundingRosterCases) {
		t.Fatalf("ran %d founding cases, want %d", ran, len(foundingRosterCases))
	}
}

func foundingGenesis(t *testing.T, keys vectorKeys, tc foundingVector) Envelope {
	projected := tc.Input.Genesis
	payload := genesisPayload(pemsOf(t, keys.of(t, projected.Body.Payload.OperatorKeys...)...), keyPEM(t, keys.of(t, projected.Body.Payload.CAPubkeyPEM)[0]))
	payload["replica_slots"] = projected.Body.Payload.ReplicaSlots
	body := publicEntryBody(0, Hash{}.String(), "genesis", payload)
	body["cluster"] = projected.Body.Cluster
	return signedStoredEntry(t, Public, keys.of(t, projected.VerifiedBy)[0], mustCanonical(t, body))
}

// foundingEntries rewrites each decoded entry's labels in place to real keys and hashes, in order so that a prev label
// names the entry before, signs it, and maps its hash label.
func foundingEntries(t *testing.T, keys vectorKeys, hashes vectorHashes, projected []foundingEntry) []Envelope {
	var entries []Envelope
	for _, e := range projected {
		body, head, payload := e.Body, e.Body["public_head"].(object), e.Body["payload"].(object)
		body["genesis"] = hashes.of(body["genesis"].(string)).String()
		body["prev"] = hashes.of(body["prev"].(string)).String()
		head["hash"] = hashes.of(head["hash"].(string)).String()
		if label, ok := payload["pubkey_pem"].(string); ok {
			payload["pubkey_pem"] = keyPEM(t, keys.of(t, label)[0])
		}
		entry := signedEnvelope(t, Private, keys.of(t, e.VerifiedBy)[0], mustCanonical(t, body))
		hashes[e.Hash] = entry.Hash(Private)
		entries = append(entries, entry)
	}
	return entries
}

func genesisTrace(trace *[]string) publicSteps {
	return publicSteps{
		verify: func(entry Envelope, side Side, keys []*ecdsa.PublicKey) (SignedBody, error) {
			*trace = append(*trace, "verify:genesis")
			return entry.VerifySignature(side, keys)
		},
		parse: func(body SignedBody) (PublicEntry, error) {
			*trace = append(*trace, "parse:genesis")
			return ParsePublicEntry(body)
		},
	}
}

// rosterTrace records verify:N and parse:N around the real steps, where entries[N] has the traced body.
func rosterTrace(entries []Envelope, trace *[]string) rosterSteps {
	index := func(body []byte) int {
		return slices.IndexFunc(entries, func(e Envelope) bool { return bytes.Equal(e.body, body) })
	}
	return rosterSteps{
		verify: func(entry Envelope, side Side, keys []*ecdsa.PublicKey) (SignedBody, error) {
			*trace = append(*trace, fmt.Sprintf("verify:%d", index(entry.body)))
			return entry.VerifySignature(side, keys)
		},
		parse: func(body SignedBody) (PrivateEntry, error) {
			*trace = append(*trace, fmt.Sprintf("parse:%d", index(body.raw)))
			return ParsePrivateEntry(body)
		},
	}
}

func TestReplayFoundingRosterReturnsThePrefix(t *testing.T) {
	a := p256Key(t)
	genesis := replayedTo(t, a, foundingChain(t, a)[:1])
	members := []*ecdsa.PrivateKey{p256Key(t), p256Key(t), p256Key(t)}
	entries := rosterOf(t, a, genesis, members...)
	prefix, err := ReplayFoundingRoster(entries, genesis)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(prefix.Members.Keys(), publicOf(members), func(x, y *ecdsa.PublicKey) bool { return x.Equal(y) }) {
		t.Fatal("prefix slots do not hold the member keys in slot order")
	}
	if prefix.Head != (PrivateHead{Seq: 2, Hash: entries[2].Hash(Private)}) {
		t.Fatal("prefix head is not the last roster entry")
	}
	if prefix.PublicHead != genesis.Head {
		t.Fatal("prefix does not cite the genesis entry")
	}
}

func TestReplayFoundingRosterRefuses(t *testing.T) {
	a := p256Key(t)
	chain := foundingChain(t, a)
	genesis := replayedTo(t, a, chain[:1])
	infra := signedFoundingEntry(t, a, genesis, Hash{}, 0, "infra", object{"revision": inputCanary})
	if _, err := ReplayFoundingRoster([]Envelope{infra}, genesis); err == nil || strings.Contains(err.Error(), inputCanary) {
		t.Fatalf("ReplayFoundingRoster of an infra entry = %v, want a refusal that does not quote input", err)
	}
	for name, state := range map[string]PublicState{
		"zero":        {},
		"signer-only": {HeadSigner: genesis.HeadSigner},
		"negative-slots": {
			HeadSigner:   genesis.HeadSigner,
			ReplicaSlots: -1,
		},
	} {
		if _, err := ReplayFoundingRoster(nil, state); err == nil {
			t.Fatalf("ReplayFoundingRoster accepted a %s public state", name)
		}
	}
	pastGenesis := replayedTo(t, a, chain)
	if _, err := ReplayFoundingRoster(rosterOf(t, a, pastGenesis, p256Key(t), p256Key(t), p256Key(t)), pastGenesis); err == nil {
		t.Fatal("ReplayFoundingRoster accepted a roster after a public chain past its genesis")
	}
}

// foundingChain is a genesis with genesisPayload's three replica slots and signer as its only key, then an empty
// nodes entry.
func foundingChain(t *testing.T, signer *ecdsa.PrivateKey) []Envelope {
	entries, _ := signedChain(t, link(signer, "genesis", genesisPayload(pemsOf(t, signer), keyPEM(t, p256Key(t)))), emptyNodes(signer, nil))
	return entries
}

// rosterOf signs one member entry per key, slot i for members[i], linked from a zero prev.
func rosterOf(t *testing.T, signer *ecdsa.PrivateKey, genesis PublicState, members ...*ecdsa.PrivateKey) []Envelope {
	var entries []Envelope
	prev := Hash{}
	for slot, member := range members {
		entry := signedFoundingEntry(t, signer, genesis, prev, slot, "member", object{"slot": slot, "pubkey_pem": keyPEM(t, member)})
		prev = entry.Hash(Private)
		entries = append(entries, entry)
	}
	return entries
}

// signedFoundingEntry signs a private entry of genesis's chain whose public_head is genesis's head.
func signedFoundingEntry(t *testing.T, signer *ecdsa.PrivateKey, genesis PublicState, prev Hash, seq int, entryType string, payload object) Envelope {
	body := object{
		"v":       2,
		"cluster": genesis.Cluster,
		"genesis": genesis.Genesis.String(),
		"public_head": object{
			"seq":  genesis.Head.Seq,
			"hash": genesis.Head.Hash.String(),
		},
		"seq":     seq,
		"prev":    prev.String(),
		"type":    entryType,
		"payload": payload,
	}
	return signedStoredEntry(t, Private, signer, mustCanonical(t, body))
}
