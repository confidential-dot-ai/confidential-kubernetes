package report

import (
	"slices"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// AllowlistHistory is the allowlist digests of one session, each list oldest first as measured.
type AllowlistHistory struct {
	RouterEvents      []string
	PublicActivations []string
	RouterLeafDigest  string
}

// AllowlistAcceptance is the digests the workload policy admits and the digests whose fetched body verified.
type AllowlistAcceptance struct {
	Admitted     []string
	VerifiedBody []string
}

// ActiveAllowlistError is a failed TEE check: the active allowlist rule does not hold.
type ActiveAllowlistError struct {
	Code ErrorCode
}

func (e *ActiveAllowlistError) Error() string {
	return "active allowlist: " + string(e.Code)
}

// ActiveHistory is a copy of an allowlist history whose active allowlist rule holds; only Active returns
// one, and its zero value fails every history check.
type ActiveHistory struct {
	digests []string
	digest  string
}

// SHA256 is the active allowlist digest: the latest public activation.
func (a ActiveHistory) SHA256() string {
	return a.digest
}

// Active checks the active allowlist rule of the TEE check; callers run it before they fetch any allowlist body.
// Its error is an *ActiveAllowlistError.
func (h AllowlistHistory) Active() (ActiveHistory, error) {
	latestActivation := lastDigest(h.PublicActivations)
	switch {
	case latestActivation == "":
		return ActiveHistory{}, &ActiveAllowlistError{Code: ErrChainInvalid}
	case h.RouterLeafDigest != latestActivation:
		return ActiveHistory{}, &ActiveAllowlistError{Code: ErrLeafNotRouter}
	case lastDigest(h.RouterEvents) != latestActivation:
		return ActiveHistory{}, &ActiveAllowlistError{Code: ErrRTLogMismatch}
	}
	return ActiveHistory{
		digests: slices.Concat(h.RouterEvents, h.PublicActivations),
		digest:  latestActivation,
	}, nil
}

// CheckWorkloadHistory requires the router events and public activations, or in active mode only the
// active digest, to be admitted and to have verified bodies; every other mode is strict. It returns
// only the history fields of the policy row, and none when the check fails.
func CheckWorkloadHistory(active ActiveHistory, a AllowlistAcceptance, mode policy.History) (WorkloadCheck, bool) {
	switch {
	case active.digest == "":
		return WorkloadCheck{}, false
	case mode == policy.HistoryActive:
		return checkActiveHistory(active, a)
	}
	return checkStrictHistory(active, a)
}

func checkStrictHistory(active ActiveHistory, a AllowlistAcceptance) (WorkloadCheck, bool) {
	if !a.admitsAllVerified(active.digests) {
		return WorkloadCheck{}, false
	}
	return WorkloadCheck{
		HistoryMode:     policy.HistoryStrict,
		ActiveSHA256:    active.digest,
		UnpinnedHistory: []string{},
	}, true
}

func checkActiveHistory(active ActiveHistory, a AllowlistAcceptance) (WorkloadCheck, bool) {
	if !a.admitsVerified(active.digest) {
		return WorkloadCheck{}, false
	}
	return WorkloadCheck{
		HistoryMode:     policy.HistoryActive,
		ActiveSHA256:    active.digest,
		UnpinnedHistory: a.unadmitted(active.digests),
	}, true
}

func (a AllowlistAcceptance) admitsVerified(digest string) bool {
	return slices.Contains(a.Admitted, digest) && slices.Contains(a.VerifiedBody, digest)
}

func (a AllowlistAcceptance) admitsAllVerified(digests []string) bool {
	return !slices.ContainsFunc(digests, func(d string) bool { return !a.admitsVerified(d) })
}

// unadmitted returns the distinct digests the policy does not admit, sorted ascending, never nil.
func (a AllowlistAcceptance) unadmitted(digests []string) []string {
	unpinned := []string{}
	for _, d := range digests {
		if !slices.Contains(a.Admitted, d) {
			unpinned = append(unpinned, d)
		}
	}
	slices.Sort(unpinned)
	return slices.Compact(unpinned)
}

// lastDigest returns the newest digest of a list, or "" for an empty list.
func lastDigest(digests []string) string {
	if len(digests) == 0 {
		return ""
	}
	return digests[len(digests)-1]
}
