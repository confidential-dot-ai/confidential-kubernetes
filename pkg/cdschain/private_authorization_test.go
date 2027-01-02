package cdschain

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
)

// Bump with specCommit: re-copy private-authorization.json from test-vectors/, then update this constant.
const privateAuthorizationVectorsSHA256 = "c80fe1315f342344db885d2756f2b9781016eb21b7d9c230ab1d765250c56431"

const vectorCluster = "cluster-a"

type privateAuthorizationVector struct {
	Name  string `json:"name"`
	Input struct {
		Operation     string `json:"operation"`
		PublicHistory []struct {
			Hash         string   `json:"hash"`
			OperatorKeys []string `json:"operator_keys"`
		} `json:"public_history"`
		PrivatePrefix struct {
			Head       vectorHead `json:"head"`
			MemberKeys []string   `json:"member_keys"`
			PublicHead vectorHead `json:"public_head"`
		} `json:"private_prefix"`
		HeadsAtCAS struct {
			PublicHead  vectorHead `json:"public_head"`
			PrivateHead vectorHead `json:"private_head"`
		} `json:"heads_at_cas"`
		Commit struct {
			EntryHash  string     `json:"entry_hash"`
			PublicHead vectorHead `json:"public_head"`
		} `json:"commit"`
		CurrentInfra    string             `json:"current_infra"`
		AppliedRevision uint64             `json:"applied_revision"`
		Entry           privateVectorEntry `json:"entry"`
	} `json:"input"`
	Expected struct {
		Accepted bool     `json:"accepted"`
		Trace    []string `json:"trace"`
	} `json:"expected"`
}

type vectorHead struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

type privateVectorEntry struct {
	Hash       string  `json:"hash"`
	VerifiedBy *string `json:"verified_by"`
	Body       *struct {
		Genesis    string     `json:"genesis"`
		Prev       string     `json:"prev"`
		PublicHead vectorHead `json:"public_head"`
		Seq        uint64     `json:"seq"`
		Type       string     `json:"type"`
		Revision   uint64     `json:"revision"`
	} `json:"body"`
}

// labelHashes maps each hash label to a distinct hash, and the empty label of a JSON null to the zero hash.
type labelHashes map[string]Hash

func (h labelHashes) of(label string) Hash {
	if _, ok := h[label]; !ok && label != "" {
		h[label] = sha256.Sum256([]byte(label))
	}
	return h[label]
}

func (h labelHashes) head(head vectorHead) PublicHead {
	return PublicHead{
		Seq:  head.Seq,
		Hash: h.of(head.Hash),
	}
}

type privateInputs struct {
	operation       string
	history         PublicHistory
	prefix          PrivatePrefix
	heads           ChainHeads
	binding         CommitBinding
	liveInfra       Hash
	appliedRevision uint64
	entry           Envelope
}

func TestPrivateAuthorizationVectors(t *testing.T) {
	cases := map[string]int{}
	for _, tc := range readSpecVectors[privateAuthorizationVector](t, "private-authorization.json", privateAuthorizationVectorsSHA256) {
		cases[tc.Input.Operation]++
		t.Run(tc.Name, func(t *testing.T) {
			var trace []string
			in := vectorInputs(t, tc, func(object) {})
			parsed, next, err := in.authorize(tracedPrivateSteps(&trace))
			if (err == nil) != tc.Expected.Accepted {
				t.Fatalf("accepted = %t, want %t", err == nil, tc.Expected.Accepted)
			}
			if !slices.Equal(trace, tc.Expected.Trace) {
				t.Fatalf("trace %v differs from the vector's %d steps", trace, len(tc.Expected.Trace))
			}
			if err == nil && in.operation != "infra" {
				requireNextPrefix(t, in.entry, parsed, next)
			}
			if slices.Contains(trace, "cas") && err != nil && !errors.Is(err, ErrHeadsChanged) {
				t.Fatalf("refusal at compare-and-swap is %v, want ErrHeadsChanged", err)
			}
		})
	}
	if want := map[string]int{"append": 22, "replay": 16, "infra": 13}; !maps.Equal(cases, want) {
		t.Fatalf("got %v cases by operation, want %v", cases, want)
	}
}

// requireNextPrefix requires the prefix after an accepted entry to end at it and to hold a member entry's key.
func requireNextPrefix(t *testing.T, entry Envelope, parsed PrivateEntry, next PrivatePrefix) {
	t.Helper()
	if next.Head != (PrivateHead{Seq: parsed.Seq, Hash: entry.Hash(Private)}) || next.PublicHead != parsed.PublicHead {
		t.Fatal("the prefix after the entry does not end at it")
	}
	assignment, isMember := parsed.Payload.(MemberAssignment)
	if isMember && publicKeyPEM(t, next.Members.Keys()[assignment.Slot]) != assignment.PubkeyPEM {
		t.Fatal("the prefix after the member entry does not hold its key in its slot")
	}
}

func TestAcceptedVectorVariants(t *testing.T) {
	for _, tc := range readSpecVectors[privateAuthorizationVector](t, "private-authorization.json", privateAuthorizationVectorsSHA256) {
		if !tc.Expected.Accepted {
			continue
		}
		t.Run(tc.Name+"/another cluster", func(t *testing.T) {
			requireRefusal(t, vectorInputs(t, tc, func(o object) { o["cluster"] = inputCanary }))
		})
		if tc.Input.Operation == "infra" {
			continue
		}
		t.Run(tc.Name+"/prefix citing a fork", func(t *testing.T) {
			in := vectorInputs(t, tc, func(object) {})
			in.prefix.PublicHead.Hash = sha256.Sum256([]byte("fork"))
			requireRefusal(t, in)
		})
		t.Run(tc.Name+"/cited hash at a later seq", func(t *testing.T) {
			requireRefusal(t, vectorInputs(t, tc, func(o object) {
				cited := o["public_head"].(PublicHead)
				o["public_head"] = PublicHead{Seq: cited.Seq + 1, Hash: cited.Hash}
			}))
		})
		switch tc.Input.Entry.Body.Type {
		case "member":
			t.Run(tc.Name+"/slot outside the prefix", func(t *testing.T) {
				requireRefusal(t, vectorInputs(t, tc, func(o object) { o["payload"].(object)["slot"] = 1 }))
			})
		case "secret":
			requireInfraInPlaceOf(t, tc)
		}
	}
}

// requireInfraInPlaceOf requires an operator's infra entry in place of tc's secret to be accepted, and refused when its
// document is not for the chain.
func requireInfraInPlaceOf(t *testing.T, tc privateAuthorizationVector) {
	asInfra := func(edit func(object)) func(object) {
		return func(o object) {
			o["type"], o["payload"] = "infra", infraPayload(o["genesis"].(Hash), 1)
			edit(o["payload"].(object))
		}
	}
	t.Run(tc.Name+"/operator infra", func(t *testing.T) {
		if _, _, err := vectorInputs(t, tc, asInfra(func(object) {})).authorize(privateAuthorization); err != nil {
			t.Fatalf("operator infra entry in place of a secret: %v", err)
		}
	})
	for name, edit := range infraDocumentEdits {
		t.Run(tc.Name+"/operator infra with "+name, func(t *testing.T) {
			requireRefusal(t, vectorInputs(t, tc, asInfra(edit)))
		})
	}
}

var infraDocumentEdits = map[string]func(object){
	"another cluster_id": func(o object) { o["cluster_id"] = inputCanary },
	"another ta_genesis": func(o object) { o["ta_genesis"] = Hash{} },
	"another schema":     func(o object) { o["schema"] = inputCanary },
	"revision 0":         func(o object) { o["revision"] = 0 },
	"null router":        func(o object) { o["router"] = nil },
	"null ta":            func(o object) { o["ta"] = nil },
	"unknown field":      func(o object) { o[inputCanary] = 1 },
}

func requireRefusal(t *testing.T, in privateInputs) {
	t.Helper()
	if _, _, err := in.authorize(privateAuthorization); err == nil {
		t.Fatal("accepted the entry")
	} else if strings.Contains(err.Error(), inputCanary) {
		t.Fatalf("error %q quotes input", err)
	}
}

// vectorInputs maps tc's inputs, with edit applied to the entry body; the entry is built first, as its label names it.
func vectorInputs(t *testing.T, tc privateAuthorizationVector, edit func(object)) privateInputs {
	keys, hashes, in := vectorKeys{}, labelHashes{}, tc.Input
	entry := vectorPrivateEntry(t, in.Entry, keys, hashes, hashes.of(in.PublicHistory[0].Hash), edit)
	hashes[in.Entry.Hash] = entry.Hash(Private)
	return privateInputs{
		operation:       in.Operation,
		history:         vectorHistory(t, tc, keys, hashes),
		prefix:          vectorPrefix(t, tc, keys, hashes),
		heads:           ChainHeads{Public: hashes.head(in.HeadsAtCAS.PublicHead), Private: PrivateHead(hashes.head(in.HeadsAtCAS.PrivateHead))},
		binding:         CommitBinding{Entry: hashes.of(in.Commit.EntryHash), PublicHead: hashes.head(in.Commit.PublicHead)},
		liveInfra:       hashes.of(in.CurrentInfra),
		appliedRevision: in.AppliedRevision,
		entry:           entry,
	}
}

func (in privateInputs) authorize(steps privateSteps) (PrivateEntry, PrivatePrefix, error) {
	switch in.operation {
	case "append":
		return steps.authorizeAppend(in.history, in.prefix, in.heads, in.entry)
	case "replay":
		return steps.authorizeReplay(in.history, in.prefix, in.binding, in.entry)
	}
	parsed, err := steps.authorizeInfra(in.history, in.liveInfra, in.appliedRevision, in.entry)
	return parsed, PrivatePrefix{}, err
}

func vectorHistory(t *testing.T, tc privateAuthorizationVector, keys vectorKeys, hashes labelHashes) PublicHistory {
	var history PublicHistory
	genesis := hashes.of(tc.Input.PublicHistory[0].Hash)
	var prev Hash
	for seq, epoch := range tc.Input.PublicHistory {
		var err error
		if history, err = history.Extend(publicStateAt(uint64(seq), hashes.of(epoch.Hash), prev, genesis, publicOf(keys.of(t, epoch.OperatorKeys...)))); err != nil {
			t.Fatal(err)
		}
		prev = hashes.of(epoch.Hash)
	}
	return history
}

func publicStateAt(seq uint64, hash, prev, genesis Hash, operators []*ecdsa.PublicKey) PublicState {
	var active []OperatorKey
	for _, key := range operators {
		active = append(active, OperatorKey{Key: key})
	}
	return PublicState{
		Cluster:    vectorCluster,
		Genesis:    genesis,
		Head:       PublicHead{Seq: seq, Hash: hash},
		Prev:       prev,
		ActiveKeys: active,
	}
}

// vectorPrivateEntry signs the projected entry, by a fresh key when no key verifies it. A null body is opaque bytes.
func vectorPrivateEntry(t *testing.T, e privateVectorEntry, keys vectorKeys, hashes labelHashes, genesis Hash, edit func(object)) Envelope {
	signer := p256Key(t)
	if e.VerifiedBy != nil {
		signer = keys.of(t, *e.VerifiedBy)[0]
	}
	if e.Body == nil {
		return signedEnvelope(t, Private, signer, []byte("opaque"))
	}
	fields := privateBodyFields(e.Body.Type, privateVectorPayload(t, e.Body.Type, genesis, e.Body.Revision))
	fields["genesis"], fields["prev"], fields["seq"] = hashes.of(e.Body.Genesis), hashes.of(e.Body.Prev), e.Body.Seq
	fields["public_head"] = hashes.head(e.Body.PublicHead)
	edit(fields)
	return signedStoredEntry(t, Private, signer, mustCanonical(t, fields))
}

func privateVectorPayload(t *testing.T, entryType string, genesis Hash, revision uint64) object {
	switch entryType {
	case "member":
		return memberPayload(0, keyPEM(t, p256Key(t)))
	case "secret":
		return object{"path": "db/password", "sealed_sha256": nil}
	}
	return infraPayload(genesis, revision)
}

func infraPayload(genesis Hash, revision uint64) object {
	return object{
		"schema":     infraSchema,
		"cluster_id": vectorCluster,
		"ta_genesis": genesis,
		"revision":   revision,
		"router":     object{},
		"ta":         object{},
	}
}

func vectorPrefix(t *testing.T, tc privateAuthorizationVector, keys vectorKeys, hashes labelHashes) PrivatePrefix {
	in := tc.Input.PrivatePrefix
	return PrivatePrefix{
		Head:       PrivateHead(hashes.head(in.Head)),
		Members:    memberSlotsOf(t, publicOf(keys.of(t, in.MemberKeys...))...),
		PublicHead: hashes.head(in.PublicHead),
	}
}

func memberSlotsOf(t *testing.T, keys ...*ecdsa.PublicKey) MemberSlots {
	assigner := &p256Key(t).PublicKey
	slots := NewMemberSlots(len(keys))
	for slot, key := range keys {
		assignment := MemberAssignment{Slot: uint32(slot), PubkeyPEM: publicKeyPEM(t, key)}
		var err error
		if slots, err = slots.Assign(assignment, assigner, []*ecdsa.PublicKey{assigner}); err != nil {
			t.Fatal(err)
		}
	}
	return slots
}

func tracedPrivateSteps(trace *[]string) privateSteps {
	step := func(name string) { *trace = append(*trace, name) }
	return privateSteps{
		commit: func(binding CommitBinding, entryHash Hash, history PublicHistory) (publicEpoch, error) {
			step("commit")
			return binding.confirms(entryHash, history)
		},
		current: func(liveInfra, entryHash Hash) error {
			step("current")
			return requireCurrentInfra(liveInfra, entryHash)
		},
		verify: func(entry Envelope, keys []*ecdsa.PublicKey) (SignedBody, *ecdsa.PublicKey, error) {
			step("verify")
			return verifiedSigner(entry, keys)
		},
		parse: func(body SignedBody) (PrivateEntry, error) {
			step("parse")
			return ParsePrivateEntry(body)
		},
		cas: func(heads ChainHeads, public PublicHead, private PrivateHead) error {
			step("cas")
			return heads.requireUnchanged(public, private)
		},
	}
}

func TestAuthorizeInfraBindsTheDocument(t *testing.T) {
	vectors := readSpecVectors[privateAuthorizationVector](t, "private-authorization.json", privateAuthorizationVectorsSHA256)
	active := slices.IndexFunc(vectors, func(tc privateAuthorizationVector) bool { return tc.Name == "infra-current-active-signer" })
	if active < 0 {
		t.Fatal("no vector infra-current-active-signer")
	}
	for name, edit := range infraDocumentEdits {
		t.Run(name, func(t *testing.T) {
			requireRefusal(t, vectorInputs(t, vectors[active], func(o object) { edit(o["payload"].(object)) }))
		})
	}
}

func TestPublicHistoryRefuses(t *testing.T) {
	var empty PublicHistory
	var noEntry Envelope
	if _, _, err := AuthorizeAppend(empty, PrivatePrefix{}, ChainHeads{}, noEntry); err == nil {
		t.Fatal("append accepted an entry without a public history")
	}
	if _, _, err := AuthorizeReplay(empty, PrivatePrefix{}, CommitBinding{}, noEntry); err == nil {
		t.Fatal("replay accepted an entry without a public history")
	}
	liveInfra := noEntry.Hash(Private)
	if _, err := AuthorizeInfra(empty, liveInfra, 0, noEntry); err == nil {
		t.Fatal("infra accepted an entry without a public history")
	}
	operators := []*ecdsa.PublicKey{&p256Key(t).PublicKey}
	genesis, next := sha256.Sum256([]byte("genesis")), sha256.Sum256([]byte("next"))
	if _, err := empty.Extend(publicStateAt(0, next, Hash{}, genesis, operators)); err == nil {
		t.Fatal("Extend started a history at an entry that is not its genesis")
	}
	history, err := empty.Extend(publicStateAt(0, genesis, Hash{}, genesis, operators))
	if err != nil {
		t.Fatal(err)
	}
	otherCluster := publicStateAt(1, next, genesis, genesis, operators)
	otherCluster.Cluster = "other"
	for name, state := range map[string]PublicState{
		"skipped seq":     publicStateAt(2, next, genesis, genesis, operators),
		"another prev":    publicStateAt(1, next, next, genesis, operators),
		"another genesis": publicStateAt(1, next, genesis, next, operators),
		"another cluster": otherCluster,
	} {
		if _, err := history.Extend(state); err == nil {
			t.Fatalf("Extend accepted a state with a %s", name)
		}
	}
}
