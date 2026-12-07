//go:build !c8s_node

package taha

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// In a chain with policy keys the first nodes entry starts from no node,
// its worker entry embeds the document, and the chain takes it signed by the
// policy key.
func TestAcceptNodeWithPolicyKeys(t *testing.T) {
	f := newNodeFixture(t)
	policy := testKey(t)
	f.state.PolicyKeys = []*ecdsa.PublicKey{&policy.PublicKey}
	document := marshal(t, f.doc)
	a, err := admitOnChain(f.chain, f.state, document, f.image)
	if err != nil {
		t.Fatal(err)
	}
	set, err := refvalues.Parse(a.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Images) != 1 || !bytes.Equal(set.Images[0].LaunchFile, document) || set.Images[0].LaunchFileDigest != nil {
		t.Fatalf("admitted set = %+v, want only the worker, embedding the document", set.Images)
	}
	payload, _ := json.Marshal(cdschain.Nodes{Nodes: string(a.Nodes)})
	if _, err := f.state.SignPolicy(policy, cdschain.TypeNodes, payload); err != nil {
		t.Fatalf("the chain refuses the admission: %v", err)
	}
}
