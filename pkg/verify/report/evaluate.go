package report

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// SessionFacts are what a passed TEE check proved about one session.
type SessionFacts struct {
	EvalTimeUnix            uint64
	ClusterID               string
	TAGenesis               string
	HeadHash                string
	TATrustAnchorSHA256     string
	RouterTrustAnchorSHA256 string
	RouterTCB               TCB
	TATCB                   TCB
	OperatorChain           OperatorChain
	ActiveHistory           ActiveHistory
}

// Evidence is each check's own evidence after the TEE check and the authenticated release metadata it matched.
type Evidence struct {
	OperatorAnchors OperatorAnchors
	// Boot has no release references; a caller sets its ReferencesMatch to true.
	Boot                OwnEvidence
	BootMatches         []BootMatch
	Cluster             OwnEvidence
	ReleaseMatches      []ReleaseMatch
	Workload            OwnEvidence
	AllowlistAcceptance AllowlistAcceptance
	AllowlistMatches    map[string]AllowlistMatch // authenticated release metadata by tagged allowlist digest
}

// OwnEvidence is the result of each step of one boot, cluster or policy check, in the order the check takes them.
type OwnEvidence struct {
	ManifestsAuthentic bool
	MeetsPolicy        bool
	ReferencesMatch    bool
}

// Evaluate returns the canonical report of a session that passed the TEE check, under policy p; a failed
// session is reported with TEEFailed. A chain whose head signer is not among the pre-head keys fails the TEE check.
func Evaluate(p *policy.Policy, s SessionFacts, e Evidence) ([]byte, error) {
	signer, err := s.OperatorChain.ReportedHeadSignerPEM()
	if err != nil {
		return Encode(TEEFailed(ErrChainInvalid, s.EvalTimeUnix))
	}
	return Encode(Report{
		EvalTime: s.EvalTimeUnix,
		Cluster:  s.clusterIdentity(signer),
		Checks:   evaluateChecks(p, s, e),
	})
}

func (s SessionFacts) clusterIdentity(headSigner string) *ClusterIdentity {
	return &ClusterIdentity{
		ClusterID:               s.ClusterID,
		TAGenesis:               s.TAGenesis,
		HeadSeq:                 s.OperatorChain.HeadSeq,
		HeadHash:                s.HeadHash,
		HeadSignerPubkeyPEM:     headSigner,
		TATrustAnchorSHA256:     s.TATrustAnchorSHA256,
		RouterTrustAnchorSHA256: s.RouterTrustAnchorSHA256,
	}
}

// evaluateChecks grounds boot, cluster and policy on the operator row; each check records its own first failure.
func evaluateChecks(p *policy.Policy, s SessionFacts, e Evidence) Checks {
	operator := CheckOperator(p.Operator, s.OperatorChain, e.OperatorAnchors, time.Unix(int64(s.EvalTimeUnix), 0))
	historyMode := historyOf(p.Workload)
	history, historyHolds := CheckWorkloadHistory(s.ActiveHistory, e.AllowlistAcceptance, historyMode)
	g := Ground(OwnChecks{
		Operator:        operator.Outcome,
		Boot:            withEvidence(ownOf(p.Boot), e.Boot),
		Cluster:         withEvidence(ownOf(p.Cluster), e.Cluster),
		Workload:        withEvidence(ownOf(p.Workload), requiringHistory(e.Workload, historyHolds)),
		WorkloadHistory: historyMode,
	})
	boot := bootRow(g.Boot, e.BootMatches)
	return Checks{
		TEE:      ProvenTEE(s.RouterTCB, s.TATCB, boot),
		Boot:     boot,
		Cluster:  clusterRow(g.Cluster, e.ReleaseMatches),
		Workload: workloadRow(g.Workload, history, e.AllowlistMatches),
		Operator: operator,
	}
}

// ownOf maps the policy mode of a boot, cluster or policy check to its Own; any other value is unset, and Encode refuses its report.
func ownOf(check any) Own {
	switch check.(type) {
	case policy.Omitted:
		return OwnOmitted()
	case policy.Delegated, policy.WorkloadDelegated:
		return OwnDelegated()
	case policy.BootSet, policy.BootChannel, policy.ClusterSet, policy.ClusterChannel, policy.WorkloadSet, policy.WorkloadChannel:
		return OwnPinned()
	}
	return Own{}
}

func historyOf(check policy.WorkloadCheck) policy.History {
	switch c := check.(type) {
	case policy.WorkloadDelegated:
		return c.History
	case policy.WorkloadSet:
		return c.History
	case policy.WorkloadChannel:
		return c.History
	}
	return ""
}

// requiringHistory counts the history check among the direct requirements of the policy check.
func requiringHistory(e OwnEvidence, historyHolds bool) OwnEvidence {
	e.MeetsPolicy = e.MeetsPolicy && historyHolds
	return e
}

// withEvidence records the first failed step of a requested check; an omitted check has no evidence.
func withEvidence(own Own, e OwnEvidence) Own {
	switch {
	case own.isOmitted():
		return own
	case !e.ManifestsAuthentic:
		return own.FailedWith(ErrManifestSigstoreInvalid)
	case !e.MeetsPolicy:
		return own.FailedWith(ErrPolicyMismatch)
	case !e.ReferencesMatch:
		return own.FailedWith(ErrCrossLayerMismatch)
	}
	return own
}

func bootRow(row Outcome, matched []BootMatch) BootCheck {
	if !row.succeeded() {
		matched = nil
	}
	return BootCheck{
		Outcome: row,
		Matched: distinctBootMatches(matched),
	}
}

func clusterRow(row Outcome, matched []ReleaseMatch) ClusterCheck {
	if !row.succeeded() {
		matched = nil
	}
	return ClusterCheck{
		Outcome: row,
		Matched: distinctReleaseMatches(matched),
	}
}

// workloadRow copies the history fields and the active allowlist match onto a policy row only when it succeeded.
func workloadRow(row Outcome, history WorkloadCheck, matches map[string]AllowlistMatch) WorkloadCheck {
	if !row.succeeded() {
		return WorkloadCheck{
			Outcome: row,
		}
	}
	return WorkloadCheck{
		Outcome:         row,
		HistoryMode:     history.HistoryMode,
		ActiveSHA256:    history.ActiveSHA256,
		UnpinnedHistory: history.UnpinnedHistory,
		Matched:         activeMatch(matches, history.ActiveSHA256),
	}
}

func activeMatch(matches map[string]AllowlistMatch, activeSHA256 string) *AllowlistMatch {
	match, ok := matches[activeSHA256]
	if !ok {
		return nil
	}
	return &match
}

// distinctBootMatches sorts boot matches by role and manifest digest and keeps one per role and digest.
func distinctBootMatches(matches []BootMatch) []BootMatch {
	sorted := slices.Clone(matches)
	slices.SortFunc(sorted, func(a, b BootMatch) int {
		return cmp.Or(strings.Compare(a.Role, b.Role), strings.Compare(a.SHA256, b.SHA256))
	})
	return slices.CompactFunc(sorted, func(a, b BootMatch) bool { return a.Role == b.Role && a.SHA256 == b.SHA256 })
}

// distinctReleaseMatches sorts c8s release matches by manifest digest and keeps one per digest.
func distinctReleaseMatches(matches []ReleaseMatch) []ReleaseMatch {
	sorted := slices.Clone(matches)
	slices.SortFunc(sorted, func(a, b ReleaseMatch) int { return strings.Compare(a.SHA256, b.SHA256) })
	return slices.CompactFunc(sorted, func(a, b ReleaseMatch) bool { return a.SHA256 == b.SHA256 })
}
