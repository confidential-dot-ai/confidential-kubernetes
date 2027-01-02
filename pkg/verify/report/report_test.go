package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// attestation-spec 0c56475593261e5c5c97decb8aa2ac47d0c2f415; to bump, copy both files from the new commit and update these digests and counts.
const (
	reportsSHA256        = "cc874d1756d81be6654e969d34c84ec9259e39c1931fdafbc2b9bb0db1d3e641"
	verdictSchemasSHA256 = "191519893d27ec8e200e433de9bfa655d89f247dd806165cfc33bede273a0c70"
	reportCases          = 47
	teeFailedCases       = 8
	reportSchemaCases    = 40
)

const (
	headSignerKey = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8P2Bfur07i0inqHcfZ/5WUx/8gIK\nT5CjUsb+ySgphKjlqPSexqcz3mDwrWhF4bx6A7j3E/KC9c6hWdzD28+BWg==\n-----END PUBLIC KEY-----\n"
	testHex       = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testSHA       = "sha256:" + testHex
	testSHA2      = "sha256:123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"
	testCommit    = "0123456789abcdef0123456789abcdef01234567"
)

type vectorCase struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected json.RawMessage `json:"expected"`
}

func readCases(t *testing.T, path, digest string) []vectorCase {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != digest {
		t.Fatalf("%s: digest differs from the pin", path)
	}
	var file struct {
		Cases []vectorCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("%s: does not decode", path)
	}
	return file.Cases
}

func canonical(t *testing.T, name string, raw []byte) []byte {
	t.Helper()
	out, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatalf("%s: does not canonicalize", name)
	}
	return out
}

func TestParseSchemaVectors(t *testing.T) {
	ran := 0
	for _, c := range readCases(t, "testdata/verdict-schemas.json", verdictSchemasSHA256) {
		if c.Schema != "verify-report.schema.json" {
			continue
		}
		ran++
		_, err := Parse(canonical(t, c.Name, c.Input))
		if accepted := err == nil; accepted != (string(c.Expected) == "true") {
			t.Errorf("%s: accepted is %t", c.Name, accepted)
		}
	}
	if ran != reportSchemaCases {
		t.Fatalf("ran %d report schema cases, want %d", ran, reportSchemaCases)
	}
}

func TestReportVectors(t *testing.T) {
	ran, teeFailed := 0, 0
	for _, c := range readCases(t, "testdata/reports.json", reportsSHA256) {
		var expected struct {
			Report json.RawMessage `json:"report"`
			SHA256 string          `json:"sha256"`
		}
		if json.Unmarshal(c.Expected, &expected) != nil || expected.Report == nil {
			continue
		}
		ran++
		want := canonical(t, c.Name, expected.Report)
		r, err := Parse(want)
		if err != nil {
			t.Errorf("%s: Parse refuses the report", c.Name)
			continue
		}
		if got, err := Encode(r); err != nil || string(got) != string(want) {
			t.Errorf("%s: Encode differs from the report", c.Name)
		}
		if sum := sha256.Sum256(want); "sha256:"+hex.EncodeToString(sum[:]) != expected.SHA256 {
			t.Errorf("%s: report digest differs", c.Name)
		}
		if r.Cluster == nil {
			teeFailed++
			if got, err := Encode(TEEFailed(r.Checks.TEE.ErrorCode, r.EvalTime)); err != nil || string(got) != string(want) {
				t.Errorf("%s: TEEFailed differs from the report", c.Name)
			}
		}
	}
	if ran != reportCases || teeFailed != teeFailedCases {
		t.Fatalf("ran %d reports with %d failed TEE checks, want %d and %d", ran, teeFailed, reportCases, teeFailedCases)
	}
}

func TestParseRefusesEditedReports(t *testing.T) {
	raw, err := Encode(TEEFailed(ErrQuoteInvalid, 1))
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(string(raw), `"warning_codes":[]`)
	if len(rows)-1 != 5 {
		t.Fatalf("found %d warning_codes arrays, want 5", len(rows)-1)
	}
	for i := 1; i < len(rows); i++ {
		edited := strings.Join(rows[:i], `"warning_codes":[]`) + `"warning_codes":null` + strings.Join(rows[i:], `"warning_codes":[]`)
		if _, err := Parse([]byte(edited)); err == nil {
			t.Errorf("row %d: null warning_codes accepted", i)
		}
	}
	if _, err := Parse([]byte(strings.Replace(string(raw), `"verdict":"failed"`, `"verdict":"verified"`, 1))); err == nil {
		t.Error("a verdict that does not follow from the checks is accepted")
	}
	if _, err := Parse([]byte(strings.Replace(string(raw), Schema, "c8s.verify-report/v2", 1))); err == nil {
		t.Error("another schema is accepted")
	}
}

func TestVerdictOfAnInvalidReportIsFailed(t *testing.T) {
	unknownStatus := TEEFailed(ErrQuoteInvalid, 1)
	unknownStatus.Checks.TEE.Status = "passed"
	unknownStatus.Checks.TEE.ErrorCode = ""
	if (Report{}).Verdict() != VerdictFailed || unknownStatus.Verdict() != VerdictFailed {
		t.Error("a report that does not validate is not failed")
	}
}

func TestEncodeRefusesAClusterIdentityOnAFailedTEE(t *testing.T) {
	r := TEEFailed(ErrQuoteInvalid, 1)
	r.Cluster = &ClusterIdentity{ClusterID: "prod"}
	if _, err := Encode(r); err == nil {
		t.Error("a failed TEE check with a cluster identity is encoded")
	}
}

// completeReport has every field the schema allows and warns on active history.
func completeReport() Report {
	seq := uint64(7)
	boot := BootCheck{
		Outcome: Succeeded(StatusProven),
		Matched: []BootMatch{
			{
				Role:    "ta",
				Name:    policy.BootTA,
				Version: "1.0.0",
				SHA256:  testSHA,
				Commit:  testCommit,
			},
		},
	}
	return Report{
		EvalTime: 1700000000,
		Cluster: &ClusterIdentity{
			ClusterID:               "prod",
			TAGenesis:               testHex,
			HeadSeq:                 seq,
			HeadHash:                testHex,
			HeadSignerPubkeyPEM:     headSignerKey,
			TATrustAnchorSHA256:     testSHA,
			RouterTrustAnchorSHA256: testSHA,
		},
		Checks: Checks{
			TEE:  ProvenTEE(tdxTCB(), snpTCB(), boot),
			Boot: boot,
			Cluster: ClusterCheck{
				Outcome: Succeeded(StatusProven),
				Matched: []ReleaseMatch{
					{
						Version: "1.0.0",
						SHA256:  testSHA,
						Commit:  testCommit,
					},
				},
			},
			Workload: WorkloadCheck{
				Outcome:         Succeeded(StatusActiveOnly, WarningActiveOnlyHistory),
				HistoryMode:     policy.HistoryActive,
				ActiveSHA256:    testSHA,
				UnpinnedHistory: []string{testSHA2},
				Matched: &AllowlistMatch{
					Product: "app",
					Channel: "stable",
					Version: "2.0.0",
					Commit:  testCommit,
				},
			},
			Operator: OperatorCheck{
				Outcome:  Succeeded(StatusProven),
				ID:       "ops",
				ChainSeq: &seq,
			},
		},
	}
}

func tdxTCB() TCB {
	return TCB{
		Platform: policy.PlatformTDX,
		Status:   policy.TDXUpToDate,
	}
}

func snpTCB() TCB {
	return TCB{
		Platform: policy.PlatformSNP,
	}
}

func encodeComplete(t *testing.T) []byte {
	t.Helper()
	raw, err := Encode(completeReport())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestEncodeParseRoundTrip(t *testing.T) {
	raw := encodeComplete(t)
	r, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict() != VerdictVerifiedWithWarnings || r.Cluster.HeadSignerPubkeyPEM != headSignerKey || *r.Checks.Operator.ChainSeq != 7 {
		t.Error("parsed report differs from the encoded one")
	}
	if again, err := Encode(r); err != nil || string(again) != string(raw) {
		t.Error("encoding the parsed report changes its bytes")
	}
}

// withNull returns raw with the field at path set to null.
func withNull(t *testing.T, raw []byte, path ...string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	object := doc
	for _, key := range path[:len(path)-1] {
		object = object[key].(map[string]any)
	}
	if _, ok := object[path[len(path)-1]]; !ok {
		t.Fatalf("%v: no such field", path)
	}
	object[path[len(path)-1]] = nil
	edited, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return canonical(t, strings.Join(path, "."), edited)
}

func TestParseRefusesNullFields(t *testing.T) {
	paths := [][]string{
		{"cluster"},
		{"checks"},
		{"checks", "tee"},
		{"checks", "boot"},
		{"checks", "cluster"},
		{"checks", "policy"},
		{"checks", "operator"},
		{"checks", "tee", "router_tcb"},
		{"checks", "tee", "ta_tcb"},
		{"checks", "boot", "matched"},
		{"checks", "cluster", "matched"},
		{"checks", "policy", "matched"},
		{"checks", "policy", "unpinned_history"},
		{"checks", "operator", "chain_seq"},
	}
	raw := encodeComplete(t)
	for _, path := range paths {
		if _, err := Parse(withNull(t, raw, path...)); err == nil {
			t.Errorf("%v: null accepted", path)
		}
	}
}

func TestEncodeStrictHistoryWithEmptyUnpinnedList(t *testing.T) {
	r := completeReport()
	r.Checks.Workload = WorkloadCheck{
		Outcome:         Succeeded(StatusProven),
		HistoryMode:     policy.HistoryStrict,
		ActiveSHA256:    testSHA,
		UnpinnedHistory: []string{},
	}
	if raw, err := Encode(r); err != nil || !strings.Contains(string(raw), `"unpinned_history":[]`) {
		t.Error("an empty unpinned history is not encoded as an empty array")
	}
}

func TestErrorsDoNotQuoteValues(t *testing.T) {
	invalidUTF8 := "secret\xff"
	r := completeReport()
	r.Cluster.ClusterID = invalidUTF8
	if _, err := Encode(r); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("Encode error %v quotes the value", err)
	}
	raw := strings.Replace(string(encodeComplete(t)), `"head_hash":"`+testHex, `"head_hash":"secret`, 1)
	if _, err := Parse([]byte(raw)); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("Parse error %v quotes the value", err)
	}
}

func TestEncodeRefusesInvalidOutcomes(t *testing.T) {
	tests := []struct {
		name string
		edit func(r *Report)
	}{
		{
			name: "zero report",
			edit: func(r *Report) { *r = Report{} },
		},
		{
			name: "nil warnings",
			edit: func(r *Report) { r.Checks.Boot.WarningCodes = nil },
		},
		{
			name: "warning on an unverified row",
			edit: func(r *Report) { r.Checks.Workload.WarningCodes = []WarningCode{WarningActiveOnlyHistory} },
		},
		{
			name: "policy warning of another check",
			edit: func(r *Report) {
				*r = completeReport()
				r.Checks.Workload.WarningCodes = []WarningCode{WarningSNPKMRUngrounded}
			},
		},
		{
			name: "two policy warnings",
			edit: func(r *Report) {
				*r = completeReport()
				r.Checks.Workload.WarningCodes = []WarningCode{WarningActiveOnlyHistory, WarningActiveOnlyHistory}
			},
		},
		{
			name: "delegated operator",
			edit: func(r *Report) {
				*r = completeReport()
				r.Checks.Operator = OperatorCheck{Outcome: Succeeded(StatusDelegated)}
			},
		},
		{
			name: "ungrounded with a failure code",
			edit: func(r *Report) {
				*r = completeReport()
				r.Checks.Operator = OperatorCheck{Outcome: Failed(ErrChainInvalid)}
				r.Checks.Workload = WorkloadCheck{
					Outcome: Outcome{
						Status:       StatusUngrounded,
						ErrorCode:    ErrPolicyMismatch,
						WarningCodes: []WarningCode{},
					},
				}
			},
		},
		{
			name: "failed with the ungrounded code",
			edit: func(r *Report) { r.Checks.TEE.Outcome = Failed(ErrUngrounded) },
		},
		{
			name: "proven with an error code",
			edit: func(r *Report) {
				*r = completeReport()
				r.Checks.Boot.ErrorCode = ErrPolicyMismatch
			},
		},
		{
			name: "unknown failure code",
			edit: func(r *Report) { r.Checks.TEE.Outcome = Failed("ERR_SECRET_VALUE") },
		},
		{
			name: "proven tee without a cluster identity",
			edit: func(r *Report) {
				*r = completeReport()
				r.Cluster = nil
			},
		},
	}
	for _, tt := range tests {
		r := TEEFailed(ErrQuoteInvalid, 1)
		tt.edit(&r)
		if _, err := Encode(r); err == nil || r.Verdict() != VerdictFailed || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: encoded, not failed, or the error quotes a value: %v", tt.name, err)
		}
	}
}

func TestEncodeRefusesSchemaRuleBreaks(t *testing.T) {
	tests := []struct {
		name string
		edit func(r *Report)
	}{
		{
			name: "tcb on a failed tee",
			edit: func(r *Report) {
				*r = TEEFailed(ErrQuoteInvalid, 1)
				r.Checks.TEE.RouterTCB = new(tdxTCB())
			},
		},
		{
			name: "proven operator after a failed tee",
			edit: func(r *Report) {
				operator := r.Checks.Operator
				*r = TEEFailed(ErrQuoteInvalid, 1)
				r.Checks.Operator = operator
			},
		},
		{
			name: "matched on a failed boot row",
			edit: func(r *Report) {
				r.Checks.Boot.Outcome = Failed(ErrPolicyMismatch)
				r.Checks.Cluster = ClusterCheck{Outcome: Ungrounded()}
				r.Checks.Workload = WorkloadCheck{Outcome: Ungrounded()}
			},
		},
		{
			name: "success without unpinned_history",
			edit: func(r *Report) { r.Checks.Workload.UnpinnedHistory = nil },
		},
		{
			name: "snp tcb with a tdx status",
			edit: func(r *Report) {
				snpWithStatus := snpTCB()
				snpWithStatus.Status = policy.TDXUpToDate
				r.Checks.TEE.TATCB = &snpWithStatus
			},
		},
		{
			name: "tdx tcb without a status",
			edit: func(r *Report) { r.Checks.TEE.RouterTCB.Status = "" },
		},
		{
			name: "matched on a failed cluster row",
			edit: func(r *Report) {
				r.Checks.Cluster.Outcome = Failed(ErrPolicyMismatch)
				r.Checks.Workload = WorkloadCheck{Outcome: Ungrounded()}
			},
		},
		{
			name: "boot match of the wrong role",
			edit: func(r *Report) { r.Checks.Boot.Matched[0].Role = "worker" },
		},
		{
			name: "repeated unpinned digest",
			edit: func(r *Report) { r.Checks.Workload.UnpinnedHistory = []string{testSHA2, testSHA2} },
		},
		{
			name: "strict history with an unpinned digest",
			edit: func(r *Report) {
				r.Checks.Workload.Outcome = Succeeded(StatusProven)
				r.Checks.Workload.HistoryMode = policy.HistoryStrict
			},
		},
		{
			name: "strict history with a warning",
			edit: func(r *Report) {
				r.Checks.Workload.Outcome = Succeeded(StatusProven, WarningActiveOnlyHistory)
				r.Checks.Workload.HistoryMode = policy.HistoryStrict
				r.Checks.Workload.UnpinnedHistory = []string{}
			},
		},
		{
			name: "proven operator without a chain sequence",
			edit: func(r *Report) { r.Checks.Operator.ChainSeq = nil },
		},
		{
			name: "head signer key that is not PEM",
			edit: func(r *Report) { r.Cluster.HeadSignerPubkeyPEM = testHex },
		},
		{
			name: "snp tee without a boot check lacks its warning",
			edit: func(r *Report) {
				r.Checks.Boot = BootCheck{Outcome: Unverified()}
				r.Checks.Cluster = ClusterCheck{Outcome: Unverified()}
				r.Checks.Workload = WorkloadCheck{Outcome: Unverified()}
			},
		},
		{
			name: "delegated cluster without a proven operator",
			edit: func(r *Report) {
				r.Checks.Cluster.Outcome = Succeeded(StatusDelegated)
				r.Checks.Workload = WorkloadCheck{Outcome: Unverified()}
				r.Checks.Operator = OperatorCheck{Outcome: Unverified()}
			},
		},
		{
			name: "delegated policy without a proven operator",
			edit: func(r *Report) {
				r.Checks.Workload.Outcome = Succeeded(StatusDelegated, WarningActiveOnlyHistory)
				r.Checks.Operator = OperatorCheck{Outcome: Unverified()}
			},
		},
		{
			name: "failed boot after a failed tee",
			edit: func(r *Report) {
				*r = TEEFailed(ErrQuoteInvalid, 1)
				r.Checks.Boot.Outcome = Failed(ErrPolicyMismatch)
			},
		},
		{
			name: "ungrounded cluster after a failed tee",
			edit: func(r *Report) {
				*r = TEEFailed(ErrQuoteInvalid, 1)
				r.Checks.Cluster.Outcome = Ungrounded()
			},
		},
		{
			name: "ungrounded policy after a failed tee",
			edit: func(r *Report) {
				*r = TEEFailed(ErrQuoteInvalid, 1)
				r.Checks.Workload.Outcome = Ungrounded()
			},
		},
		{
			name: "delegated cluster after a failed boot",
			edit: func(r *Report) {
				r.Checks.Boot = BootCheck{Outcome: Failed(ErrPolicyMismatch)}
				r.Checks.Cluster.Outcome = Succeeded(StatusDelegated)
				r.Checks.Workload = WorkloadCheck{Outcome: Unverified()}
			},
		},
		{
			name: "active_only policy after a delegated cluster",
			edit: func(r *Report) { r.Checks.Cluster.Outcome = Succeeded(StatusDelegated) },
		},
		{
			name: "delegated policy after an unverified cluster",
			edit: func(r *Report) {
				r.Checks.Cluster = ClusterCheck{Outcome: Unverified()}
				r.Checks.Workload.Outcome = Succeeded(StatusDelegated, WarningActiveOnlyHistory)
			},
		},
		{
			name: "proven policy after a delegated cluster",
			edit: func(r *Report) {
				r.Checks.Cluster.Outcome = Succeeded(StatusDelegated)
				r.Checks.Workload.Outcome = Succeeded(StatusProven)
				r.Checks.Workload.HistoryMode = policy.HistoryStrict
				r.Checks.Workload.UnpinnedHistory = []string{}
			},
		},
		{
			name: "unverified tee",
			edit: func(r *Report) {
				r.Checks.TEE.Status = StatusUnverified
				r.Cluster = nil
			},
		},
		{
			name: "ungrounded operator",
			edit: func(r *Report) { r.Checks.Operator = OperatorCheck{Outcome: Ungrounded()} },
		},
		{
			name: "active_only boot",
			edit: func(r *Report) {
				r.Checks.Boot = BootCheck{Outcome: Succeeded(StatusActiveOnly)}
				r.Checks.Cluster = ClusterCheck{Outcome: Unverified()}
				r.Checks.Workload = WorkloadCheck{Outcome: Unverified()}
			},
		},
		{
			name: "strict history on an active_only policy",
			edit: func(r *Report) {
				r.Checks.Workload.Outcome = Succeeded(StatusActiveOnly)
				r.Checks.Workload.HistoryMode = policy.HistoryStrict
				r.Checks.Workload.UnpinnedHistory = []string{}
			},
		},
		{
			name: "unknown history mode",
			edit: func(r *Report) { r.Checks.Workload.HistoryMode = "relaxed" },
		},
		{
			name: "proven operator without an id",
			edit: func(r *Report) { r.Checks.Operator.ID = "" },
		},
		{
			name: "boot match without a version",
			edit: func(r *Report) { r.Checks.Boot.Matched[0].Version = "" },
		},
		{
			name: "boot match with a 64-digit commit",
			edit: func(r *Report) { r.Checks.Boot.Matched[0].Commit = testHex },
		},
		{
			name: "boot match with an untagged digest",
			edit: func(r *Report) { r.Checks.Boot.Matched[0].SHA256 = testHex },
		},
		{
			name: "boot match of an unknown role without a name",
			edit: func(r *Report) {
				r.Checks.Boot.Matched[0].Role = "router"
				r.Checks.Boot.Matched[0].Name = ""
			},
		},
		{
			name: "repeated boot match",
			edit: func(r *Report) { r.Checks.Boot.Matched = append(r.Checks.Boot.Matched, r.Checks.Boot.Matched[0]) },
		},
		{
			name: "release match with an untagged digest",
			edit: func(r *Report) { r.Checks.Cluster.Matched[0].SHA256 = testHex },
		},
		{
			name: "release match without a version",
			edit: func(r *Report) { r.Checks.Cluster.Matched[0].Version = "" },
		},
		{
			name: "release match with a 64-digit commit",
			edit: func(r *Report) { r.Checks.Cluster.Matched[0].Commit = testHex },
		},
		{
			name: "repeated release match",
			edit: func(r *Report) {
				r.Checks.Cluster.Matched = append(r.Checks.Cluster.Matched, r.Checks.Cluster.Matched[0])
			},
		},
		{
			name: "allowlist match without a channel",
			edit: func(r *Report) { r.Checks.Workload.Matched.Channel = "" },
		},
		{
			name: "allowlist match without a product",
			edit: func(r *Report) { r.Checks.Workload.Matched.Product = "" },
		},
		{
			name: "allowlist match without a version",
			edit: func(r *Report) { r.Checks.Workload.Matched.Version = "" },
		},
		{
			name: "allowlist match with a 64-digit commit",
			edit: func(r *Report) { r.Checks.Workload.Matched.Commit = testHex },
		},
		{
			name: "untagged active digest",
			edit: func(r *Report) { r.Checks.Workload.ActiveSHA256 = testHex },
		},
		{
			name: "untagged unpinned digest",
			edit: func(r *Report) { r.Checks.Workload.UnpinnedHistory = []string{testHex} },
		},
		{
			name: "empty cluster id",
			edit: func(r *Report) { r.Cluster.ClusterID = "" },
		},
		{
			name: "tagged ta genesis",
			edit: func(r *Report) { r.Cluster.TAGenesis = testSHA },
		},
		{
			name: "untagged router trust anchor",
			edit: func(r *Report) { r.Cluster.RouterTrustAnchorSHA256 = testHex },
		},
		{
			name: "untagged ta trust anchor",
			edit: func(r *Report) { r.Cluster.TATrustAnchorSHA256 = testHex },
		},
		{
			name: "unknown tdx status",
			edit: func(r *Report) { r.Checks.TEE.RouterTCB.Status = "UNKNOWN" },
		},
		{
			name: "unknown platform",
			edit: func(r *Report) { r.Checks.TEE.TATCB.Platform = "sgx" },
		},
		{
			name: "proven tee without a router tcb",
			edit: func(r *Report) { r.Checks.TEE.RouterTCB = nil },
		},
		{
			name: "proven tee without a ta tcb",
			edit: func(r *Report) { r.Checks.TEE.TATCB = nil },
		},
		{
			name: "eval time above the JSON integer limit",
			edit: func(r *Report) { r.EvalTime = maxJSONInteger + 1 },
		},
		{
			name: "head sequence above the JSON integer limit",
			edit: func(r *Report) { r.Cluster.HeadSeq = maxJSONInteger + 1 },
		},
		{
			name: "chain sequence above the JSON integer limit",
			edit: func(r *Report) { *r.Checks.Operator.ChainSeq = maxJSONInteger + 1 },
		},
		{
			name: "ta tcb on a failed tee",
			edit: func(r *Report) {
				*r = TEEFailed(ErrQuoteInvalid, 1)
				r.Checks.TEE.TATCB = new(tdxTCB())
			},
		},
		{
			name: "matched on a failed policy row",
			edit: func(r *Report) {
				matched := r.Checks.Workload.Matched
				r.Checks.Workload = WorkloadCheck{Outcome: Failed(ErrPolicyMismatch)}
				r.Checks.Workload.Matched = matched
			},
		},
		{
			name: "history mode on a failed policy row",
			edit: func(r *Report) {
				r.Checks.Workload = WorkloadCheck{Outcome: Failed(ErrPolicyMismatch)}
				r.Checks.Workload.HistoryMode = policy.HistoryStrict
			},
		},
		{
			name: "active digest on a failed policy row",
			edit: func(r *Report) {
				r.Checks.Workload = WorkloadCheck{Outcome: Failed(ErrPolicyMismatch)}
				r.Checks.Workload.ActiveSHA256 = testSHA
			},
		},
		{
			name: "unpinned history on a failed policy row",
			edit: func(r *Report) {
				r.Checks.Workload = WorkloadCheck{Outcome: Failed(ErrPolicyMismatch)}
				r.Checks.Workload.UnpinnedHistory = []string{}
			},
		},
	}
	for _, tt := range tests {
		r := completeReport()
		tt.edit(&r)
		if _, err := Encode(r); err == nil || r.Verdict() != VerdictFailed {
			t.Errorf("%s: encoded or not failed", tt.name)
		}
	}
}

func TestSizeCap(t *testing.T) {
	r := completeReport()
	r.Cluster.ClusterID = strings.Repeat("a", maxReportBytes)
	if _, err := Encode(r); err == nil {
		t.Error("Encode accepts a report above the size cap")
	}
	long := `"cluster_id":"` + strings.Repeat("a", maxReportBytes) + `"`
	raw := strings.Replace(string(encodeComplete(t)), `"cluster_id":"prod"`, long, 1)
	if _, err := Parse([]byte(raw)); err == nil {
		t.Error("Parse accepts a report above the size cap")
	}
}

func TestProvenTEEWarnsOnlyWithoutBootCheck(t *testing.T) {
	if tee := ProvenTEE(tdxTCB(), snpTCB(), BootCheck{Outcome: Unverified()}); !slices.Equal(tee.WarningCodes, []WarningCode{WarningSNPKMRUngrounded}) {
		t.Error("an SNP TA without a boot check does not warn")
	}
	if tee := ProvenTEE(snpTCB(), tdxTCB(), BootCheck{Outcome: Unverified()}); !tee.hasWarning() {
		t.Error("an SNP router without a boot check does not warn")
	}
	if tee := ProvenTEE(snpTCB(), tdxTCB(), BootCheck{Outcome: Failed(ErrPolicyMismatch)}); tee.hasWarning() {
		t.Error("an SNP TEE after a failed boot check warns")
	}
}

func TestOutcomeConstructorsWriteWarningArrays(t *testing.T) {
	for _, o := range []Outcome{Unverified(), Failed(ErrQuoteInvalid), Ungrounded(), Succeeded(StatusProven)} {
		if o.WarningCodes == nil {
			t.Errorf("%s: warning_codes is nil", o.Status)
		}
	}
}

func TestEncodeAcceptsTheLargestJSONIntegers(t *testing.T) {
	r := completeReport()
	r.EvalTime = maxJSONInteger
	r.Cluster.HeadSeq = maxJSONInteger
	*r.Checks.Operator.ChainSeq = maxJSONInteger
	if _, err := Encode(r); err != nil {
		t.Errorf("the largest JSON integers are refused: %v", err)
	}
}

func TestVerdictFailsOverWarnings(t *testing.T) {
	r := completeReport()
	r.Checks.Operator = OperatorCheck{Outcome: Failed(ErrChainInvalid)}
	raw, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(raw)
	if err != nil || parsed.Verdict() != VerdictFailed || !parsed.Checks.Workload.hasWarning() {
		t.Error("a failed check with a warning elsewhere is not failed with the warning kept")
	}
}
