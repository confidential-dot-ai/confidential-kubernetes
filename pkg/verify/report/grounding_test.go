package report

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// attestation-spec 0c56475593261e5c5c97decb8aa2ac47d0c2f415; to bump, copy the file and update its SHA-256 and the counts.
const (
	groundingSHA256       = "a2dd715adfe232e4bdb2c568e0e7a9f032f490c8735cc006db0382cebf936039"
	groundingModeCases    = 32
	groundingColumns      = 224
	groundingRejectPolicy = 67
)

const (
	groundingDigest  = `{"sha256":"` + testSHA + `"}`
	groundingChannel = `"mode":"signed_channel","semver_range":">=1.0.0","sigstore_workflow":"https://github.com/example/release/.github/workflows/release.yml","url_prefix":"https://releases.example/"`
)

var (
	// groundingRecordCases ground node records; this test runs the check mode cases.
	groundingRecordCases = []string{
		"all-historical-ta-and-active-pools",
		"retired-ta",
		"retired-router",
		"historical-ta-boot-unpinned",
		"historical-ta-c8s-unpinned",
		"other-active-pool-boot-unpinned",
		"other-active-pool-c8s-unpinned",
	}
	groundingBootPolicies = map[string]string{
		"omit":           `{"mode":"omit"}`,
		"operator":       `{"mode":"operator"}`,
		"set":            `{"mode":"set","refs":[` + groundingDigest + `]}`,
		"signed_channel": `{"allowed_names":["boot-ta"],` + groundingChannel + `}`,
	}
	groundingClusterPolicies = map[string]string{
		"omit":           `{"mode":"omit"}`,
		"operator":       `{"mode":"operator"}`,
		"set":            `{"mode":"set","refs":[` + groundingDigest + `]}`,
		"signed_channel": `{` + groundingChannel + `}`,
	}
	groundingOperatorPolicies = map[string]string{
		"omit": `{"mode":"omit"}`,
		"set":  `{"id":"example","keys":[` + strconv.Quote(headSignerKey) + `],"mode":"set"}`,
	}
	groundingOwnOfMode = map[string]Own{
		"omit":           OwnOmitted(),
		"operator":       OwnDelegated(),
		"set":            OwnPinned(),
		"signed_channel": OwnPinned(),
	}
)

type groundingModes struct {
	Boot     string `json:"boot"`
	Cluster  string `json:"cluster"`
	Operator string `json:"operator"`
}

type groundingRows struct {
	Boot     Status  `json:"boot"`
	Cluster  Status  `json:"cluster"`
	Workload Status  `json:"policy"`
	Operator Status  `json:"operator"`
	Verdict  Verdict `json:"verdict"`
}

// splitGroundingColumn splits a vector column such as "set:active" into the policy mode and its history.
func splitGroundingColumn(column string) (string, policy.History) {
	mode, history, _ := strings.Cut(column, ":")
	return mode, policy.History(history)
}

func groundingWorkloadPolicy(column string) string {
	mode, history := splitGroundingColumn(column)
	switch mode {
	case "operator":
		return `{"history":"` + string(history) + `","mode":"operator"}`
	case "set":
		return `{"history":"` + string(history) + `","mode":"set","refs":[` + groundingDigest + `]}`
	case "signed_channel":
		return `{"channel":"stable","history":"` + string(history) + `","product":"example",` + groundingChannel + `}`
	}
	return `{"mode":"omit"}`
}

func groundingPolicy(modes groundingModes, column string) []byte {
	return []byte(`{"checks":{"boot":` + groundingBootPolicies[modes.Boot] +
		`,"cluster":` + groundingClusterPolicies[modes.Cluster] +
		`,"operator":` + groundingOperatorPolicies[modes.Operator] +
		`,"policy":` + groundingWorkloadPolicy(column) +
		`,"tee":{"platforms":["tdx"],"tdx_tcb_statuses":["UpToDate"]}},"schema":"c8s.verify-policy/v1"}`)
}

// groundColumn reports one vector column with the rows of Ground behind a proven TDX tee check.
func groundColumn(modes groundingModes, column string) Report {
	r := completeReport()
	if modes.Operator == "omit" {
		r.Checks.Operator = OperatorCheck{Outcome: Unverified()}
	}
	workloadMode, history := splitGroundingColumn(column)
	g := Ground(OwnChecks{
		Operator:        r.Checks.Operator.Outcome,
		Boot:            groundingOwnOfMode[modes.Boot],
		Cluster:         groundingOwnOfMode[modes.Cluster],
		Workload:        groundingOwnOfMode[workloadMode],
		WorkloadHistory: history,
	})
	r.Checks.Boot.Outcome, r.Checks.Cluster.Outcome = g.Boot, g.Cluster
	if !g.Boot.isGrounded() {
		r.Checks.Boot.Matched = nil
	}
	if !g.Cluster.isGrounded() {
		r.Checks.Cluster.Matched = nil
	}
	r.Checks.Workload = groundedWorkload(g.Workload, history)
	r.Checks.TEE = ProvenTEE(tdxTCB(), tdxTCB(), r.Checks.Boot)
	return r
}

func groundedWorkload(row Outcome, history policy.History) WorkloadCheck {
	if !row.succeeded() {
		return WorkloadCheck{
			Outcome: row,
		}
	}
	return WorkloadCheck{
		Outcome:         row,
		HistoryMode:     history,
		ActiveSHA256:    testSHA,
		UnpinnedHistory: []string{},
	}
}

func groundingRowsOf(r Report) groundingRows {
	return groundingRows{
		Boot:     r.Checks.Boot.Status,
		Cluster:  r.Checks.Cluster.Status,
		Workload: r.Checks.Workload.Status,
		Operator: r.Checks.Operator.Status,
		Verdict:  r.Verdict(),
	}
}

func decodeGroundingCase(t *testing.T, c vectorCase) (groundingModes, map[string]json.RawMessage) {
	t.Helper()
	var modes groundingModes
	var expected map[string]json.RawMessage
	if json.Unmarshal(c.Input, &modes) != nil || json.Unmarshal(c.Expected, &expected) != nil {
		t.Fatalf("%s: input or expected does not decode", c.Name)
	}
	return modes, expected
}

func checkPolicyRejected(t *testing.T, name string, modes groundingModes, column string) {
	t.Helper()
	if _, err := policy.Parse(groundingPolicy(modes, column)); err == nil {
		t.Errorf("%s %s: policy accepted, want refused", name, column)
	}
}

func checkColumnGrounded(t *testing.T, name string, modes groundingModes, column string, want json.RawMessage) {
	t.Helper()
	var wantRows groundingRows
	got := groundColumn(modes, column)
	_, parseErr := policy.Parse(groundingPolicy(modes, column))
	_, encodeErr := Encode(got)
	switch {
	case parseErr != nil:
		t.Errorf("%s %s: policy refused", name, column)
	case json.Unmarshal(want, &wantRows) != nil:
		t.Errorf("%s %s: expected rows do not decode", name, column)
	case groundingRowsOf(got) != wantRows:
		t.Errorf("%s %s: statuses or verdict differ", name, column)
	case encodeErr != nil:
		t.Errorf("%s %s: rows do not encode", name, column)
	}
}

func TestGroundingVectors(t *testing.T) {
	modeCases, columns, rejected := 0, 0, 0
	for _, c := range readCases(t, "testdata/grounding.json", groundingSHA256) {
		if slices.Contains(groundingRecordCases, c.Name) {
			continue
		}
		modeCases++
		modes, expected := decodeGroundingCase(t, c)
		for column, want := range expected {
			columns++
			if string(want) == `"reject_policy"` {
				rejected++
				checkPolicyRejected(t, c.Name, modes, column)
			} else {
				checkColumnGrounded(t, c.Name, modes, column, want)
			}
		}
	}
	if modeCases != groundingModeCases || columns != groundingColumns || rejected != groundingRejectPolicy {
		t.Fatalf("ran %d cases, %d columns and %d rejected policies, want %d, %d and %d",
			modeCases, columns, rejected, groundingModeCases, groundingColumns, groundingRejectPolicy)
	}
}

func TestGroundFailures(t *testing.T) {
	tests := []struct {
		name string
		own  OwnChecks
		want Grounded
	}{
		{
			name: "failed boot grounds neither cluster nor workload",
			own: OwnChecks{
				Operator: Succeeded(StatusProven),
				Boot:     OwnPinned().FailedWith(ErrPolicyMismatch),
				Cluster:  OwnPinned().FailedWith(ErrCrossLayerMismatch),
				Workload: OwnPinned(),
			},
			want: Grounded{
				Boot:     Failed(ErrPolicyMismatch),
				Cluster:  Ungrounded(),
				Workload: Ungrounded(),
			},
		},
		{
			name: "failed boot without a code leaves cluster and workload ungrounded",
			own: OwnChecks{
				Operator: Succeeded(StatusProven),
				Boot:     OwnPinned().FailedWith(""),
				Cluster:  OwnPinned(),
				Workload: OwnPinned(),
			},
			want: Grounded{
				Boot:     Failed(""),
				Cluster:  Ungrounded(),
				Workload: Ungrounded(),
			},
		},
		{
			name: "unset workload fails without a code",
			own: OwnChecks{
				Operator: Succeeded(StatusProven),
				Boot:     OwnPinned(),
				Cluster:  OwnPinned(),
			},
			want: Grounded{
				Boot:     Succeeded(StatusProven),
				Cluster:  Succeeded(StatusProven),
				Workload: Failed(""),
			},
		},
		{
			name: "omitted boot keeps its failure and omitted checks above it stay unverified",
			own: OwnChecks{
				Operator: Succeeded(StatusProven),
				Boot:     OwnOmitted().FailedWith(ErrPolicyMismatch),
				Cluster:  OwnOmitted(),
				Workload: OwnOmitted(),
			},
			want: Grounded{
				Boot:     Failed(ErrPolicyMismatch),
				Cluster:  Unverified(),
				Workload: Unverified(),
			},
		},
		{
			name: "failed operator grounds no delegated boot",
			own: OwnChecks{
				Operator: Failed(ErrPolicyMismatch),
				Boot:     OwnDelegated(),
				Cluster:  OwnPinned(),
				Workload: OwnPinned(),
			},
			want: Grounded{
				Boot:     Ungrounded(),
				Cluster:  Ungrounded(),
				Workload: Ungrounded(),
			},
		},
		{
			name: "failed operator leaves a pinned boot proven and grounds no delegated cluster",
			own: OwnChecks{
				Operator: Failed(ErrPolicyMismatch),
				Boot:     OwnPinned(),
				Cluster:  OwnDelegated().FailedWith(ErrManifestSigstoreInvalid),
				Workload: OwnPinned(),
			},
			want: Grounded{
				Boot:     Succeeded(StatusProven),
				Cluster:  Ungrounded(),
				Workload: Ungrounded(),
			},
		},
		{
			name: "failed operator grounds no delegated workload above pinned checks",
			own: OwnChecks{
				Operator:        Failed(ErrPolicyMismatch),
				Boot:            OwnPinned(),
				Cluster:         OwnPinned(),
				Workload:        OwnDelegated(),
				WorkloadHistory: policy.HistoryActive,
			},
			want: Grounded{
				Boot:     Succeeded(StatusProven),
				Cluster:  Succeeded(StatusProven),
				Workload: Ungrounded(),
			},
		},
		{
			name: "omitted operator grounds no delegated boot",
			own: OwnChecks{
				Operator: Unverified(),
				Boot:     OwnDelegated(),
				Cluster:  OwnOmitted(),
				Workload: OwnOmitted(),
			},
			want: Grounded{
				Boot:     Ungrounded(),
				Cluster:  Unverified(),
				Workload: Unverified(),
			},
		},
		{
			name: "delegated boot that fails its own evidence under a proven operator keeps its code",
			own: OwnChecks{
				Operator: Succeeded(StatusProven),
				Boot:     OwnDelegated().FailedWith(ErrManifestSigstoreInvalid),
				Cluster:  OwnPinned(),
				Workload: OwnPinned(),
			},
			want: Grounded{
				Boot:     Failed(ErrManifestSigstoreInvalid),
				Cluster:  Ungrounded(),
				Workload: Ungrounded(),
			},
		},
		{
			name: "failed workload above a delegated boot keeps its code and no warning",
			own: OwnChecks{
				Operator:        Succeeded(StatusProven),
				Boot:            OwnDelegated(),
				Cluster:         OwnPinned(),
				Workload:        OwnPinned().FailedWith(ErrCrossLayerMismatch),
				WorkloadHistory: policy.HistoryActive,
			},
			want: Grounded{
				Boot:     Succeeded(StatusDelegated),
				Cluster:  Succeeded(StatusDelegated),
				Workload: Failed(ErrCrossLayerMismatch),
			},
		},
	}
	for _, tt := range tests {
		if got := Ground(tt.own); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: rows differ", tt.name)
		}
	}
}
