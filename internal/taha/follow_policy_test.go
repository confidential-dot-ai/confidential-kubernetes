package taha

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// policyChain is a chain with policy keys: a policy entry, an operator-keys
// entry and another policy entry after the genesis.
func policyChain(t *testing.T) []cdschain.Entry {
	t.Helper()
	newKey := func() (*ecdsa.PrivateKey, string) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pem, err := cdschain.PublicKeyPEM(&k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return k, pem
	}
	marshal := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	op, opPEM := newKey()
	policy, policyPEM := newKey()
	_, member := newKey()
	g, err := cdschain.Sign(op, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: marshal(cdschain.Genesis{
		Endpoints:    []string{"a:1"},
		Members:      []string{member},
		OperatorKeys: opPEM,
		CAKey:        member,
		Accepted:     []cdschain.Build{{Measurements: testutil.TAPinDocument(testutil.TestMeasurement, "schemaVersion: c8s-ta/v1"), Version: "v1.0.0"}},
		PolicyKeys:   policyPEM,
		Evidence:     []cdschain.Evidence{{Slot: 0, Evidence: []byte{0xee}}},
	})})
	if err != nil {
		t.Fatal(err)
	}
	state, err := cdschain.VerifyGenesis(g)
	if err != nil {
		t.Fatal(err)
	}
	entries := []cdschain.Entry{g}
	add := func(e cdschain.Entry, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if state, err = state.Apply(e); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	doc, err := allowlist.ParseJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{"w":{"label":"w","containers":[{"digest":"sha256:` + strings.Repeat("1", 64) + `","command":{"policy":"any"},"args":{"policy":"any"}}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := doc.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	allow := func() {
		add(state.SignPolicy(policy, cdschain.TypePolicy, marshal(cdschain.Policy{Allowlist: canonical})))
	}
	allow()
	add(cdschain.Sign(op, cdschain.Body{Cluster: "lane", Seq: 2, Prev: state.Head.Hash, Type: cdschain.TypeOperatorKeys, Payload: marshal(cdschain.OperatorKeys{Keys: opPEM})}))
	allow()
	return entries
}

// FollowPolicy returns the policy entries it verified after known up to the
// confirmed head, and none of a tail it cut.
func TestFollowPolicyReturnsThePolicyEntriesItVerified(t *testing.T) {
	all := policyChain(t)
	whole := func(int) []cdschain.Entry { return all }
	plain := func(armtls.Pins) (*http.Client, error) { return http.DefaultClient, nil }
	head := func(i int) *cdschain.Head { h, _ := cdschain.Verify(all[:i+1]); return &h.Head }
	known, policy, err := FollowPolicy(context.Background(), fakeReplica(t, whole, Status{Held: head(2)}), nil, nil, http.DefaultClient, plain)
	if err != nil {
		t.Fatal(err)
	}
	if got := seqs(policy); !slices.Equal(got, []uint64{1}) {
		t.Errorf("FollowPolicy(head 2) policy entries = %v, want [1]", got)
	}
	if len(policy) == 1 && cdschain.Hash(policy[0].Hash) != all[1].Hash() {
		t.Errorf("FollowPolicy(head 2) entry 1 hash = %x, want %x", policy[0].Hash, all[1].Hash())
	}
	_, policy, err = FollowPolicy(context.Background(), fakeReplica(t, whole, Status{Held: head(3)}), nil, known, http.DefaultClient, plain)
	if err != nil {
		t.Fatal(err)
	}
	if got := seqs(policy); !slices.Equal(got, []uint64{3}) {
		t.Errorf("FollowPolicy(after head 2) policy entries = %v, want [3]", got)
	}
}

func seqs(entries []cdschain.PolicyEntry) []uint64 {
	var out []uint64
	for _, e := range entries {
		out = append(out, e.Seq)
	}
	return out
}
