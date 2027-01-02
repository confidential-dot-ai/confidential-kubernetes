package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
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
