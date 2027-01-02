package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// attestation-spec 0c56475593261e5c5c97decb8aa2ac47d0c2f415; to bump, copy the file from the new commit and update its digest and counts.
const (
	reportsSHA256  = "cc874d1756d81be6654e969d34c84ec9259e39c1931fdafbc2b9bb0db1d3e641"
	reportCases    = 47
	teeFailedCases = 8
)

type vectorCase struct {
	Name     string          `json:"name"`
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
		want, err := jcs.Canonicalize(expected.Report)
		if err != nil {
			t.Fatalf("%s: does not canonicalize", c.Name)
		}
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
