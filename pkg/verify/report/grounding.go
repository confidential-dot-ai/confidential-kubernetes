package report

import (
	"slices"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// Own is the policy mode of a check and what the check's own evidence showed, before its
// prerequisites count. The zero value is an unset check and grounds nothing.
type Own struct {
	mode    mode
	failed  bool
	failure ErrorCode
}

type mode int

const (
	modeUnset mode = iota
	modeOmitted
	modePinned
	modeDelegated
)

// OwnOmitted is a check that the policy omits.
func OwnOmitted() Own {
	return Own{
		mode: modeOmitted,
	}
}

// OwnPinned is a check whose evidence passed against references that the policy itself pins.
func OwnPinned() Own {
	return Own{
		mode: modePinned,
	}
}

// OwnDelegated is a check whose evidence passed against the references of the operator's signed policy.
func OwnDelegated() Own {
	return Own{
		mode: modeDelegated,
	}
}

// FailedWith is the same check with evidence that failed with code.
func (o Own) FailedWith(code ErrorCode) Own {
	return Own{
		mode:    o.mode,
		failed:  true,
		failure: code,
	}
}

func (o Own) isOmitted() bool {
	return o.mode == modeOmitted
}

// OwnChecks holds the own result of each check that grounding decides.
type OwnChecks struct {
	Operator        Outcome // the operator row; only tee grounds it
	Boot            Own
	Cluster         Own
	Workload        Own
	WorkloadHistory policy.History
}

// Grounded holds the boot, cluster and workload rows after their prerequisites count.
type Grounded struct {
	Boot     Outcome
	Cluster  Outcome
	Workload Outcome
}

// Ground decides the boot, cluster and workload rows after a passed tee check; a failed tee check
// takes TEEFailed instead. Boot needs tee, cluster needs boot, and workload needs boot and cluster.
// An omitted check that did not fail is unverified. Any other check is ungrounded if a prerequisite
// did not succeed or it is delegated without a proven operator; else failed if its evidence failed;
// else delegated if it or a prerequisite is delegated; else proven.
// INVARIANT: the boot, cluster and policy row outcomes of a report come only from Ground.
func Ground(own OwnChecks) Grounded {
	operatorProven := own.Operator.Status == StatusProven
	boot := own.Boot.ground(operatorProven)
	cluster := own.Cluster.ground(operatorProven, boot)
	workload := own.Workload.ground(operatorProven, boot, cluster)
	return Grounded{
		Boot:     boot,
		Cluster:  cluster,
		Workload: withHistory(workload, own.WorkloadHistory),
	}
}

func (o Own) ground(operatorProven bool, prerequisites ...Outcome) Outcome {
	switch {
	case o.mode == modeUnset:
		return Failed("")
	case o.mode == modeOmitted && !o.failed:
		return Unverified()
	case !o.isGrounded(operatorProven, prerequisites):
		return Ungrounded()
	case o.failed:
		return Failed(o.failure)
	case o.mode == modeDelegated || anyDelegated(prerequisites):
		return Succeeded(StatusDelegated)
	}
	return Succeeded(StatusProven)
}

func (o Own) isGrounded(operatorProven bool, prerequisites []Outcome) bool {
	delegationGrounded := o.mode != modeDelegated || operatorProven
	return delegationGrounded && allSucceeded(prerequisites)
}

func allSucceeded(rows []Outcome) bool {
	return !slices.ContainsFunc(rows, func(row Outcome) bool { return !row.succeeded() })
}

func anyDelegated(rows []Outcome) bool {
	return slices.ContainsFunc(rows, func(row Outcome) bool { return row.Status == StatusDelegated })
}

// withHistory marks a successful workload row that verified only the active allowlist.
func withHistory(workload Outcome, history policy.History) Outcome {
	if history != policy.HistoryActive || !workload.succeeded() {
		return workload
	}
	status := workload.Status
	if status == StatusProven {
		status = StatusActiveOnly
	}
	return Succeeded(status, WarningActiveOnlyHistory)
}
