package report

import (
	"bytes"
	"errors"
	"slices"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// OperatorChain is what chain replay proved about the head entry, with keys as the chain's public key PEM texts:
// PreHeadKeyPEMs were in force before the head, ActiveKeyPEMs after it, and HeadSignerKeyPEM verified the head signature.
type OperatorChain struct {
	HeadSeq          uint64
	PreHeadKeyPEMs   []string
	ActiveKeyPEMs    []string
	HeadSignerKeyPEM string
}

// OperatorAnchors are the operator identities that the measured TA and router trust anchors name, nil for none.
type OperatorAnchors struct {
	TA     *AnchorIdentity
	Router *AnchorIdentity
}

// AnchorIdentity is the operator identity URL of one trust anchor and the authenticated document fetched from it.
type AnchorIdentity struct {
	URL      string
	Document OperatorDocument
}

// OperatorDocument is a c8s.operator-identity/v1 document.
type OperatorDocument struct {
	ID   string
	Keys []OperatorDocumentKey
}

// OperatorDocumentKey is an operator key and the window in which a document vouches for it.
type OperatorDocumentKey struct {
	PublicKeyPEM string
	NotBefore    time.Time
	NotAfter     time.Time
}

var errHeadSignerNotPreHead = errors.New("operator chain: the head signer is not in the key set in force before the head")

// ReportedHeadSignerPEM is the report's head signer text: the first pre-head key text with the head signer's DER.
func (c OperatorChain) ReportedHeadSignerPEM() (string, error) {
	i := slices.IndexFunc(c.PreHeadKeyPEMs, isSameKey(c.HeadSignerKeyPEM))
	if i < 0 {
		return "", errHeadSignerNotPreHead
	}
	return c.PreHeadKeyPEMs[i], nil
}

// CheckOperator decides the operator row from the one source of trusted keys that check selects.
func CheckOperator(check policy.OperatorCheck, chain OperatorChain, anchors OperatorAnchors, evalTime time.Time) OperatorCheck {
	switch c := check.(type) {
	case policy.Omitted:
		return OperatorCheck{
			Outcome: Unverified(),
		}
	case policy.OperatorKeys:
		return checkPinnedKeys(c, chain)
	case policy.OperatorIdentities:
		return checkIdentities(c, chain, anchors, evalTime)
	default:
		return operatorMismatch()
	}
}

func checkPinnedKeys(check policy.OperatorKeys, chain OperatorChain) OperatorCheck {
	isPinned := containsKey(check.Keys, chain.HeadSignerKeyPEM)
	if !isPinned || !chain.isSignedByRetainedKey(check.MinChainSeq) {
		return operatorMismatch()
	}
	return operatorProven(check.ID, chain.HeadSeq)
}

func checkIdentities(check policy.OperatorIdentities, chain OperatorChain, anchors OperatorAnchors, evalTime time.Time) OperatorCheck {
	ta, router, ok := permittedDocuments(check.Identities, anchors)
	if !ok || !isOneOperator(ta, router) || !chain.isSignedByRetainedKey(check.MinChainSeq) {
		return operatorMismatch()
	}
	// INVARIANT: the signer is an active key (isSignedByRetainedKey), so vouching for every active key covers it.
	if !vouchesForEvery([]OperatorDocument{ta, router}, chain.ActiveKeyPEMs, evalTime) {
		return operatorMismatch()
	}
	return operatorProven(ta.ID, chain.HeadSeq)
}

// permittedDocuments returns the TA and router documents when both anchors name an identity the policy lists.
func permittedDocuments(identities []policy.OperatorIdentity, anchors OperatorAnchors) (ta, router OperatorDocument, ok bool) {
	if !isPermitted(identities, anchors.TA) || !isPermitted(identities, anchors.Router) {
		return OperatorDocument{}, OperatorDocument{}, false
	}
	return anchors.TA.Document, anchors.Router.Document, true
}

func isPermitted(identities []policy.OperatorIdentity, anchor *AnchorIdentity) bool {
	return anchor != nil && slices.ContainsFunc(identities, func(id policy.OperatorIdentity) bool {
		return id.URL == anchor.URL
	})
}

func isOneOperator(ta, router OperatorDocument) bool {
	return ta.ID != "" && ta.ID == router.ID
}

// isSignedByRetainedKey holds when the head signer was in force before the head and after it, at or above minSeq.
func (c OperatorChain) isSignedByRetainedKey(minSeq *uint64) bool {
	signer := c.HeadSignerKeyPEM
	return containsKey(c.PreHeadKeyPEMs, signer) && containsKey(c.ActiveKeyPEMs, signer) && (minSeq == nil || c.HeadSeq >= *minSeq)
}

func vouchesForEvery(docs []OperatorDocument, keys []string, evalTime time.Time) bool {
	for _, doc := range docs {
		valid := validKeyDERs(doc, evalTime)
		for _, key := range keys {
			if der, ok := publicKeyDER(key); !ok || !valid[string(der)] {
				return false
			}
		}
	}
	return true
}

// validKeyDERs is the set of DERs of the document keys whose window holds evalTime, both ends included.
func validKeyDERs(doc OperatorDocument, evalTime time.Time) map[string]bool {
	valid := map[string]bool{}
	for _, k := range doc.Keys {
		der, ok := publicKeyDER(k.PublicKeyPEM)
		inWindow := !evalTime.Before(k.NotBefore) && !evalTime.After(k.NotAfter)
		if ok && inWindow {
			valid[string(der)] = true
		}
	}
	return valid
}

func containsKey(set []string, key string) bool {
	return slices.ContainsFunc(set, isSameKey(key))
}

// isSameKey compares public keys by the DER of their SubjectPublicKeyInfo; a text that does not decode matches nothing.
func isSameKey(want string) func(string) bool {
	wantDER, wantOK := publicKeyDER(want)
	return func(key string) bool {
		der, ok := publicKeyDER(key)
		return wantOK && ok && bytes.Equal(der, wantDER)
	}
}

func publicKeyDER(text string) ([]byte, bool) {
	block, err := certutil.DecodePEMBlockStrict([]byte(text), "PUBLIC KEY")
	if err != nil {
		return nil, false
	}
	return block.Bytes, true
}

func operatorProven(id string, headSeq uint64) OperatorCheck {
	return OperatorCheck{
		Outcome:  Succeeded(StatusProven),
		ID:       id,
		ChainSeq: &headSeq,
	}
}

func operatorMismatch() OperatorCheck {
	return OperatorCheck{
		Outcome: Failed(ErrPolicyMismatch),
	}
}
