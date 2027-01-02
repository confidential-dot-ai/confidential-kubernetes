package report

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// attestation-spec 0c56475593261e5c5c97decb8aa2ac47d0c2f415; to bump, copy the file and update its SHA-256 and the counts.
const (
	historySHA256       = "eb41f0b7a11e7b7cec487ddcc72f773ac27e02b63d2ce54cd74e0fa45cce9748"
	historyCases        = 20
	historySkippedCases = 2
)

var historyNodeRuleCases = []string{"only-consecutive-repeats-collapse", "return-to-evil"}

type historyInput struct {
	RouterEvents       []string       `json:"rtlog"`
	PublicActivations  []string       `json:"public_log"`
	RouterLeaf         string         `json:"mesh_leaf"`
	Admitted           []string       `json:"admitted"`
	VerifiedBody       []string       `json:"available"`
	History            policy.History `json:"history"`
	PrerequisiteStatus Status         `json:"lower"`
}

type historyResult struct {
	Status          Status        `json:"status"`
	Active          string        `json:"active"`
	UnpinnedHistory []string      `json:"unpinned_history"`
	WarningCodes    []WarningCode `json:"warning_codes"`
	ErrorCode       ErrorCode     `json:"error_code"`
	Verdict         Verdict       `json:"verdict"`
}

// historyDigest maps a vector symbol to a tagged digest; the mapping keeps the order of symbols.
func historyDigest(symbol string) string {
	return "sha256:" + hex.EncodeToString([]byte(symbol)) + strings.Repeat("0", 64-2*len(symbol))
}

func historyDigests(symbols []string) []string {
	digests := slices.Clone(symbols)
	for i, symbol := range digests {
		digests[i] = historyDigest(symbol)
	}
	return digests
}

func (in historyInput) history() AllowlistHistory {
	return AllowlistHistory{
		RouterEvents:      historyDigests(in.RouterEvents),
		PublicActivations: historyDigests(in.PublicActivations),
		RouterLeafDigest:  historyDigest(in.RouterLeaf),
	}
}

func (in historyInput) acceptance() AllowlistAcceptance {
	return AllowlistAcceptance{
		Admitted:     historyDigests(in.Admitted),
		VerifiedBody: historyDigests(in.VerifiedBody),
	}
}

func decodeHistoryCase(t *testing.T, c vectorCase) (historyInput, historyResult) {
	t.Helper()
	var in historyInput
	var want historyResult
	if json.Unmarshal(c.Input, &in) != nil || json.Unmarshal(c.Expected, &want) != nil {
		t.Fatalf("%s: input or expected does not decode", c.Name)
	}
	if want.Active != "" {
		want.Active = historyDigest(want.Active)
	}
	want.UnpinnedHistory = historyDigests(want.UnpinnedHistory)
	return in, want
}

func activeAllowlistCode(t *testing.T, err error) ErrorCode {
	t.Helper()
	var failure *ActiveAllowlistError
	if !errors.As(err, &failure) {
		t.Fatal("Active: error is not an ActiveAllowlistError")
	}
	return failure.Code
}

// prerequisiteOwn is the own result of the boot and cluster checks below a policy check of status lower.
func prerequisiteOwn(t *testing.T, lower Status) Own {
	t.Helper()
	switch lower {
	case StatusProven:
		return OwnPinned()
	case StatusDelegated:
		return OwnDelegated()
	}
	t.Fatal("lower: neither proven nor delegated")
	return Own{}
}

func historyOwn(passed bool) Own {
	if !passed {
		return OwnPinned().FailedWith(ErrPolicyMismatch)
	}
	return OwnPinned()
}

// groundedPolicyRow copies the history fields onto the grounded row only when the row succeeded.
func groundedPolicyRow(fields WorkloadCheck, row Outcome) WorkloadCheck {
	if !row.succeeded() {
		return WorkloadCheck{
			Outcome: row,
		}
	}
	fields.Outcome = row
	return fields
}

// historyReport grounds the history check of one vector above pinned or delegated prerequisites.
func historyReport(t *testing.T, in historyInput) Report {
	t.Helper()
	r := completeReport()
	active, err := in.history().Active()
	if err != nil {
		return TEEFailed(activeAllowlistCode(t, err), r.EvalTime)
	}
	fields, passed := CheckWorkloadHistory(active, in.acceptance(), in.History)
	lower := prerequisiteOwn(t, in.PrerequisiteStatus)
	g := Ground(OwnChecks{
		Operator:        r.Checks.Operator.Outcome,
		Boot:            lower,
		Cluster:         lower,
		Workload:        historyOwn(passed),
		WorkloadHistory: in.History,
	})
	r.Checks.Boot.Outcome, r.Checks.Cluster.Outcome = g.Boot, g.Cluster
	r.Checks.Workload = groundedPolicyRow(fields, g.Workload)
	return r
}

func projectHistory(r Report) historyResult {
	switch {
	case r.Checks.TEE.Status == StatusFailed:
		return historyResult{
			ErrorCode: r.Checks.TEE.ErrorCode,
			Verdict:   r.Verdict(),
		}
	case r.Checks.Workload.Status == StatusFailed:
		return historyResult{
			ErrorCode: r.Checks.Workload.ErrorCode,
			Verdict:   r.Verdict(),
		}
	}
	return historyResult{
		Status:          r.Checks.Workload.Status,
		Active:          r.Checks.Workload.ActiveSHA256,
		UnpinnedHistory: r.Checks.Workload.UnpinnedHistory,
		WarningCodes:    r.Checks.Workload.WarningCodes,
		Verdict:         r.Verdict(),
	}
}

// failsActiveRule reports a history.json failure that is not ERR_POLICY_MISMATCH, the only policy row code.
func failsActiveRule(want historyResult) bool {
	return want.ErrorCode != "" && want.ErrorCode != ErrPolicyMismatch
}

func checkHistoryReport(t *testing.T, name string, in historyInput, want historyResult) {
	t.Helper()
	r := historyReport(t, in)
	_, err := Encode(r)
	switch {
	case err != nil:
		t.Errorf("%s: report does not encode", name)
	case !reflect.DeepEqual(projectHistory(r), want):
		t.Errorf("%s: history result differs", name)
	case failsActiveRule(want) != (r.Checks.TEE.Status == StatusFailed):
		t.Errorf("%s: failure recorded on the wrong check", name)
	case r.Checks.Workload.succeeded() && r.Checks.Workload.HistoryMode != in.History:
		t.Errorf("%s: history_mode differs from the policy", name)
	}
}

func TestWorkloadHistoryVectors(t *testing.T) {
	ran, skipped := 0, 0
	for _, c := range readCases(t, "testdata/history.json", historySHA256) {
		if slices.Contains(historyNodeRuleCases, c.Name) {
			skipped++
			t.Run(c.Name, func(t *testing.T) { t.Skip("tests the node's rule to extend its log only on a change") })
			continue
		}
		ran++
		in, want := decodeHistoryCase(t, c)
		checkHistoryReport(t, c.Name, in, want)
	}
	if ran != historyCases || skipped != historySkippedCases {
		t.Fatalf("ran %d history cases and skipped %d, want %d and %d", ran, skipped, historyCases, historySkippedCases)
	}
}

func TestStrictHistoryFailsTheActiveAllowlistRule(t *testing.T) {
	tests := []struct {
		name string
		in   historyInput
		want ErrorCode
	}{
		{
			name: "router leaf is not the latest activation",
			in: historyInput{
				RouterEvents:      []string{"b"},
				PublicActivations: []string{"a", "b"},
				RouterLeaf:        "a",
			},
			want: ErrLeafNotRouter,
		},
		{
			name: "last router event is not the latest activation",
			in: historyInput{
				RouterEvents:      []string{"b", "a"},
				PublicActivations: []string{"a", "b"},
				RouterLeaf:        "b",
			},
			want: ErrRTLogMismatch,
		},
		{
			name: "no router event",
			in: historyInput{
				RouterEvents:      []string{},
				PublicActivations: []string{"b"},
				RouterLeaf:        "b",
			},
			want: ErrRTLogMismatch,
		},
	}
	for _, tt := range tests {
		tt.in.Admitted = []string{"a", "b"}
		tt.in.VerifiedBody = []string{"a", "b"}
		tt.in.History = policy.HistoryStrict
		r := historyReport(t, tt.in)
		if r.Checks.TEE.ErrorCode != tt.want || r.Cluster != nil {
			t.Errorf("%s: tee does not fail with %s", tt.name, tt.want)
		}
	}
}

func TestEmptyActiveDigestFails(t *testing.T) {
	h := AllowlistHistory{
		RouterEvents:      []string{""},
		PublicActivations: []string{""},
	}
	if _, err := h.Active(); activeAllowlistCode(t, err) != ErrChainInvalid {
		t.Error("an empty latest activation does not fail with ERR_CHAIN_INVALID")
	}
	a := AllowlistAcceptance{
		Admitted:     []string{""},
		VerifiedBody: []string{""},
	}
	for _, mode := range []policy.History{"", policy.HistoryStrict, policy.HistoryActive} {
		if _, passed := CheckWorkloadHistory(ActiveHistory{}, a, mode); passed {
			t.Errorf("%q: the zero active history passes", mode)
		}
	}
}

func TestCheckWorkloadHistory(t *testing.T) {
	tests := []struct {
		name   string
		in     historyInput
		want   WorkloadCheck
		passed bool
	}{
		{
			name: "empty mode is strict and refuses an unadmitted earlier activation",
			in: historyInput{
				RouterEvents:      []string{"b"},
				PublicActivations: []string{"a", "b"},
				RouterLeaf:        "b",
				Admitted:          []string{"b"},
				VerifiedBody:      []string{"a", "b"},
			},
		},
		{
			name: "empty mode is strict and passes an admitted history",
			in: historyInput{
				RouterEvents:      []string{"b"},
				PublicActivations: []string{"a", "b"},
				RouterLeaf:        "b",
				Admitted:          []string{"a", "b"},
				VerifiedBody:      []string{"a", "b"},
			},
			want: WorkloadCheck{
				HistoryMode:     policy.HistoryStrict,
				ActiveSHA256:    historyDigest("b"),
				UnpinnedHistory: []string{},
			},
			passed: true,
		},
		{
			name: "active refuses an admitted active digest without a verified body",
			in: historyInput{
				RouterEvents:      []string{"a"},
				PublicActivations: []string{"a"},
				RouterLeaf:        "a",
				Admitted:          []string{"a"},
				VerifiedBody:      []string{},
				History:           policy.HistoryActive,
			},
		},
		{
			name: "active lists the unadmitted digests sorted and distinct",
			in: historyInput{
				RouterEvents:      []string{"c", "a", "c", "b"},
				PublicActivations: []string{"c", "b"},
				RouterLeaf:        "b",
				Admitted:          []string{"b"},
				VerifiedBody:      []string{"b"},
				History:           policy.HistoryActive,
			},
			want: WorkloadCheck{
				HistoryMode:     policy.HistoryActive,
				ActiveSHA256:    historyDigest("b"),
				UnpinnedHistory: historyDigests([]string{"a", "c"}),
			},
			passed: true,
		},
	}
	for _, tt := range tests {
		h := tt.in.history()
		active, err := h.Active()
		if err != nil {
			t.Fatalf("%s: Active fails", tt.name)
		}
		if active.SHA256() != h.PublicActivations[len(h.PublicActivations)-1] {
			t.Errorf("%s: active digest is not the latest activation", tt.name)
		}
		row, passed := CheckWorkloadHistory(active, tt.in.acceptance(), tt.in.History)
		if !reflect.DeepEqual(row, tt.want) || passed != tt.passed {
			t.Errorf("%s: history fields differ", tt.name)
		}
		if !reflect.DeepEqual(h, tt.in.history()) {
			t.Errorf("%s: the measured history changed", tt.name)
		}
		clear(h.RouterEvents)
		clear(h.PublicActivations)
		if again, _ := CheckWorkloadHistory(active, tt.in.acceptance(), tt.in.History); !reflect.DeepEqual(again, row) {
			t.Errorf("%s: the result depends on the history after Active", tt.name)
		}
	}
}

func TestWorkloadHistoryAboveDelegatedPrerequisites(t *testing.T) {
	in := historyInput{
		RouterEvents:       []string{"a"},
		PublicActivations:  []string{"a"},
		RouterLeaf:         "a",
		Admitted:           []string{"a"},
		VerifiedBody:       []string{"a"},
		History:            policy.HistoryStrict,
		PrerequisiteStatus: StatusDelegated,
	}
	strict := historyReport(t, in).Checks.Workload
	in.History = policy.HistoryActive
	active := historyReport(t, in).Checks.Workload
	if strict.Status != StatusDelegated || len(strict.WarningCodes) != 0 {
		t.Error("strict history above delegated prerequisites is not delegated without a warning")
	}
	if active.Status != StatusDelegated || !slices.Equal(active.WarningCodes, []WarningCode{WarningActiveOnlyHistory}) {
		t.Error("active history above delegated prerequisites is not delegated with its warning")
	}
}
