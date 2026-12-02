package taha

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"slices"
	"testing"

	haapi "github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// With --policy-key a resolution is signed, and goes only to a replica that
// takes it: halted on the fork, or holding no entry at its seq.
func TestSignResolutions(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keep, drop := cdschain.Hash{1}, cdschain.Hash{2}
	statuses := []*haapi.Status{
		{Held: &cdschain.Head{Cluster: "lane", Seq: 5}, Fork: &haapi.Fork{Seq: 5, Mine: drop, Theirs: keep}},
		{Held: &cdschain.Head{Cluster: "lane", Seq: 4}},
		{Held: &cdschain.Head{Cluster: "lane", Seq: 6}},
		{Held: &cdschain.Head{Cluster: "lane", Seq: 7}, Fork: &haapi.Fork{Seq: 6}},
		{Held: &cdschain.Head{Cluster: "lane", Seq: 3}},
	}
	reqs, err := signResolutions(resolutions(statuses, "lane", 5, keep, drop), statuses, key)
	if err != nil {
		t.Fatal(err)
	}
	var slots []int
	for slot, req := range reqs {
		slots = append(slots, slot)
		signed := slices.Concat([]byte("c8s-cds-resolve-v1\x00\x04lane"), binary.BigEndian.AppendUint64(nil, 5), keep[:], drop[:])
		if err := operatorauth.VerifyDetached([]*ecdsa.PublicKey{&key.PublicKey}, signed, req.PolicySig); err != nil {
			t.Errorf("slot %d: %v", slot, err)
		}
	}
	if slices.Sort(slots); !slices.Equal(slots, []int{0, 1}) {
		t.Fatalf("signResolutions sends to slots %v, want [0 1]", slots)
	}
}
