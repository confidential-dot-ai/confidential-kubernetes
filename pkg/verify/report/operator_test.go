package report

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

const operatorClusterCases = 39

type operatorInput struct {
	EvalTime int64 `json:"eval_time"`
	Modes    struct {
		Operator string `json:"operator"`
	} `json:"modes"`
	Cluster *struct {
		HeadSeq uint64 `json:"head_seq"`
	} `json:"cluster"`
	KeyPEMByLabel     map[string]string                 `json:"chain_keys"`
	PreHeadKeyLabels  []string                          `json:"pre_head_key_labels"`
	ActiveKeyLabels   []string                          `json:"active_key_labels"`
	HeadSignerLabel   string                            `json:"head_signer_label"`
	MinChainSeq       *uint64                           `json:"min_chain_seq"`
	PinnedID          string                            `json:"id"`
	PinnedKeys        []string                          `json:"keys"`
	PermittedURLs     []string                          `json:"permitted_urls"`
	OperatorDocuments map[string]operatorVectorDocument `json:"operator_documents"`
}

type operatorVectorDocument struct {
	URL  string `json:"url"`
	ID   string `json:"id"`
	Keys []struct {
		Label     string    `json:"label"`
		NotBefore time.Time `json:"not_before"`
		NotAfter  time.Time `json:"not_after"`
	} `json:"keys"`
}

type operatorExpected struct {
	Report struct {
		Cluster *struct {
			HeadSignerPubkeyPEM string `json:"head_signer_pubkey_pem"`
		} `json:"cluster"`
		Checks struct {
			Operator json.RawMessage `json:"operator"`
		} `json:"checks"`
	} `json:"report"`
}

func TestOperatorVectors(t *testing.T) {
	ran := 0
	for _, c := range readCases(t, "testdata/reports.json", reportsSHA256) {
		if isRejectedPolicy(c) {
			continue
		}
		in, expected := decodeOperatorCase(t, c)
		if expected.Report.Cluster == nil {
			continue
		}
		ran++
		chain := in.chain()
		row := CheckOperator(in.policyCheck(t, c.Name), chain, in.anchors(), time.Unix(in.EvalTime, 0))
		if got, err := jcs.Marshal(row); err != nil || string(got) != string(canonical(t, c.Name, expected.Report.Checks.Operator)) {
			t.Errorf("%s: operator row differs", c.Name)
		}
		if signer, err := chain.ReportedHeadSignerPEM(); err != nil || signer != expected.Report.Cluster.HeadSignerPubkeyPEM {
			t.Errorf("%s: head signer key text differs", c.Name)
		}
	}
	if ran != operatorClusterCases {
		t.Fatalf("ran %d cases with a cluster identity, want %d", ran, operatorClusterCases)
	}
}

// isRejectedPolicy holds for a case whose expected value is the rejection code of its policy, not a report.
func isRejectedPolicy(c vectorCase) bool {
	var code string
	return json.Unmarshal(c.Expected, &code) == nil
}

func decodeOperatorCase(t *testing.T, c vectorCase) (operatorInput, operatorExpected) {
	t.Helper()
	var in operatorInput
	var expected operatorExpected
	if json.Unmarshal(c.Input, &in) != nil || json.Unmarshal(c.Expected, &expected) != nil {
		t.Fatalf("%s: does not decode", c.Name)
	}
	return in, expected
}

func (in operatorInput) chain() OperatorChain {
	return OperatorChain{
		HeadSeq:          in.Cluster.HeadSeq,
		PreHeadKeyPEMs:   in.keyPEMs(in.keySetOrSigner(in.PreHeadKeyLabels)),
		ActiveKeyPEMs:    in.keyPEMs(in.keySetOrSigner(in.ActiveKeyLabels)),
		HeadSignerKeyPEM: in.KeyPEMByLabel[in.HeadSignerLabel],
	}
}

// keySetOrSigner makes the head signer the whole key set that the vectors of an omitted operator check leave out.
func (in operatorInput) keySetOrSigner(labels []string) []string {
	if labels == nil {
		return []string{in.HeadSignerLabel}
	}
	return labels
}

func (in operatorInput) policyCheck(t *testing.T, name string) policy.OperatorCheck {
	switch {
	case in.Modes.Operator == "omit":
		return policy.Omitted{}
	case in.PinnedKeys != nil:
		return policy.OperatorKeys{
			ID:          in.PinnedID,
			Keys:        in.PinnedKeys,
			MinChainSeq: in.MinChainSeq,
		}
	case in.PermittedURLs != nil:
		return policy.OperatorIdentities{
			Identities:  in.identities(),
			MinChainSeq: in.MinChainSeq,
		}
	}
	t.Fatalf("%s: no operator check", name)
	return nil
}

func (in operatorInput) identities() []policy.OperatorIdentity {
	identities := make([]policy.OperatorIdentity, len(in.PermittedURLs))
	for i, url := range in.PermittedURLs {
		identities[i] = policy.OperatorIdentity{URL: url}
	}
	return identities
}

func (in operatorInput) anchors() OperatorAnchors {
	return OperatorAnchors{
		TA:     in.anchor("ta"),
		Router: in.anchor("router"),
	}
}

func (in operatorInput) anchor(role string) *AnchorIdentity {
	doc, ok := in.OperatorDocuments[role]
	if !ok {
		return nil
	}
	keys := make([]OperatorDocumentKey, len(doc.Keys))
	for i, k := range doc.Keys {
		keys[i] = OperatorDocumentKey{
			PublicKeyPEM: in.KeyPEMByLabel[k.Label],
			NotBefore:    k.NotBefore,
			NotAfter:     k.NotAfter,
		}
	}
	return &AnchorIdentity{
		URL: doc.URL,
		Document: OperatorDocument{
			ID:   doc.ID,
			Keys: keys,
		},
	}
}

func (in operatorInput) keyPEMs(labels []string) []string {
	texts := make([]string, len(labels))
	for i, label := range labels {
		texts[i] = in.KeyPEMByLabel[label]
	}
	return texts
}

func TestReportedHeadSignerPEM(t *testing.T) {
	lf := operatorTestKeyPEM(t)
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	other := operatorTestKeyPEM(t)
	chain := OperatorChain{
		PreHeadKeyPEMs:   []string{other, lf, crlf},
		HeadSignerKeyPEM: crlf,
	}
	if got, err := chain.ReportedHeadSignerPEM(); err != nil || got != lf {
		t.Error("the reported head signer is not the first pre-head text with the signer's DER")
	}
	chain.PreHeadKeyPEMs = []string{other}
	if _, err := chain.ReportedHeadSignerPEM(); err == nil || strings.Contains(err.Error(), "PUBLIC KEY") {
		t.Errorf("a head signer outside the pre-head set is accepted, or the error quotes a key: %v", err)
	}
}

func TestCheckOperator(t *testing.T) {
	signer, other := operatorTestKeyPEM(t), operatorTestKeyPEM(t)
	evalTime := time.Unix(100, 0)
	endorsed := OperatorChain{
		HeadSeq:          7,
		PreHeadKeyPEMs:   []string{signer},
		ActiveKeyPEMs:    []string{signer},
		HeadSignerKeyPEM: signer,
	}
	signerAddedByHead := endorsed
	signerAddedByHead.PreHeadKeyPEMs = []string{other}
	pinned := policy.OperatorKeys{
		ID:   "local",
		Keys: []string{signer},
	}
	identities := policy.OperatorIdentities{
		Identities: []policy.OperatorIdentity{{URL: "https://example.org"}},
	}
	vouchedKeys := []OperatorDocumentKey{{
		PublicKeyPEM: signer,
		NotBefore:    evalTime,
		NotAfter:     evalTime.Add(time.Hour),
	}}
	listed := &AnchorIdentity{
		URL: "https://example.org",
		Document: OperatorDocument{
			ID:   "op",
			Keys: vouchedKeys,
		},
	}
	unnamed, unlisted := *listed, *listed
	unnamed.Document.ID = ""
	unlisted.URL = "https://other.example.org"
	unlistedWithoutKeys := &AnchorIdentity{URL: unlisted.URL}
	mismatch := OperatorCheck{Outcome: Failed(ErrPolicyMismatch)}
	provenAs := func(id string) OperatorCheck {
		return OperatorCheck{
			Outcome:  Succeeded(StatusProven),
			ID:       id,
			ChainSeq: &endorsed.HeadSeq,
		}
	}
	anchorsOf := func(ta, router *AnchorIdentity) OperatorAnchors {
		return OperatorAnchors{
			TA:     ta,
			Router: router,
		}
	}
	tests := []struct {
		name    string
		check   policy.OperatorCheck
		chain   OperatorChain
		anchors OperatorAnchors
		want    OperatorCheck
	}{
		{
			name:    "identities of one operator",
			check:   identities,
			chain:   endorsed,
			anchors: anchorsOf(listed, listed),
			want:    provenAs("op"),
		},
		{
			name:    "a router anchor whose URL the policy does not list",
			check:   identities,
			chain:   endorsed,
			anchors: anchorsOf(listed, &unlisted),
			want:    mismatch,
		},
		{
			name:    "documents without an id",
			check:   identities,
			chain:   endorsed,
			anchors: anchorsOf(&unnamed, &unnamed),
			want:    mismatch,
		},
		{
			name:    "pinned keys with anchors that name no listed identity",
			check:   pinned,
			chain:   endorsed,
			anchors: anchorsOf(unlistedWithoutKeys, unlistedWithoutKeys),
			want:    provenAs("local"),
		},
		{
			name:  "a signer outside the pre-head set",
			check: pinned,
			chain: signerAddedByHead,
			want:  mismatch,
		},
		{
			name:  "a missing check",
			check: nil,
			chain: endorsed,
			want:  mismatch,
		},
	}
	for _, tt := range tests {
		if got := CheckOperator(tt.check, tt.chain, tt.anchors, evalTime); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: got status %q", tt.name, got.Status)
		}
	}
}

func operatorTestKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}))
}
