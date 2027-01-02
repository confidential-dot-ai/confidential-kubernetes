package checkflags

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// Spec vector digest at attestation-spec 0c56475593261e5c5c97decb8aa2ac47d0c2f415; bump by copying
// test-vectors/verdict-schemas.json from a newer commit, then update its SHA-256 and the case counts.
const (
	verdictSchemasSHA256      = "191519893d27ec8e200e433de9bfa655d89f247dd806165cfc33bede273a0c70"
	verifyPolicySchema        = "verify-policy.schema.json"
	verifyPolicyCases         = 60
	acceptedVerifyPolicyCases = 8
)

type schemaCase struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected bool            `json:"expected"`
}

// policyCases maps each verify-policy case name to its case.
func policyCases(t *testing.T) map[string]schemaCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/verdict-schemas.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != verdictSchemasSHA256 {
		t.Fatal("verdict-schemas.json: digest differs from the pin")
	}
	var file struct {
		Cases []schemaCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal("verdict-schemas.json: does not decode")
	}
	cases := map[string]schemaCase{}
	for _, c := range file.Cases {
		if c.Schema == verifyPolicySchema {
			cases[c.Name] = c
		}
	}
	return cases
}

// buildOver builds f over the input of the case named file, read through a fake reader.
func buildOver(cases map[string]schemaCase, file string, f Flags) (*policy.Policy, []byte, error) {
	f.PolicyFile = file
	return Build(f, func(name string) ([]byte, error) {
		if c, ok := cases[name]; ok {
			return c.Input, nil
		}
		return nil, errors.New("open " + name + ": no such file")
	})
}

func mustParse(t *testing.T, raw []byte) *policy.Policy {
	t.Helper()
	p, err := policy.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTeeOnlyOmitsEveryCheckButTheTEE(t *testing.T) {
	p := mustParse(t, policyCases(t)["tee-only"].Input)
	for _, check := range []any{p.Boot, p.Cluster, p.Workload, p.Operator} {
		if _, ok := check.(policy.Omitted); !ok {
			t.Errorf("tee-only: a %T check is not omitted", check)
		}
	}
}

func TestBuildWithOnlyAPolicyFileFollowsSchemaVectors(t *testing.T) {
	cases := policyCases(t)
	accepted := 0
	for name, c := range cases {
		p, canonical, err := buildOver(cases, name, Flags{})
		if (err == nil) != c.Expected {
			t.Errorf("%s: accepted is %t, want %t", name, err == nil, c.Expected)
		}
		if err != nil {
			continue
		}
		accepted++
		want, _ := jcs.Canonicalize(c.Input)
		if !reflect.DeepEqual(p, mustParse(t, c.Input)) || !bytes.Equal(canonical, want) {
			t.Errorf("%s: policy or bytes differ from the file", name)
		}
	}
	if len(cases) != verifyPolicyCases || accepted != acceptedVerifyPolicyCases {
		t.Fatalf("ran %d cases with %d accepted, want %d with %d", len(cases), accepted, verifyPolicyCases, acceptedVerifyPolicyCases)
	}
}

type caseCheck struct {
	Refs    []policy.ManifestDigest `json:"refs"`
	History string                  `json:"history"`
}

func checkOfCase(t *testing.T, c schemaCase, member string) caseCheck {
	t.Helper()
	var doc struct {
		Checks map[string]caseCheck `json:"checks"`
	}
	if err := json.Unmarshal(c.Input, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Checks[member]
}

// pinValues writes each ref of a case's check as a flag value: https://...#<hex> with a URL, else sha256:<hex>.
func pinValues(t *testing.T, c schemaCase, member string) []string {
	t.Helper()
	refs := checkOfCase(t, c, member).Refs
	if len(refs) == 0 {
		t.Fatalf("%s: %s has no refs", c.Name, member)
	}
	values := make([]string, len(refs))
	for i, ref := range refs {
		values[i] = ref.SHA256
		if ref.URL != "" {
			values[i] = ref.URL + "#" + strings.TrimPrefix(ref.SHA256, "sha256:")
		}
	}
	return values
}

func allThree(value string) Flags {
	return Flags{
		Boot:    []string{value},
		Cluster: []string{value},
		Policy:  []string{value},
	}
}

func TestFlagsGiveTheChecksOfVectorCases(t *testing.T) {
	cases := policyCases(t)
	urls := cases["manifest-urls-and-allowlist-digest"]
	delegatedActive := allThree("operator")
	delegatedActive.PolicyHistory = "active"
	tests := map[string]struct {
		file, want string
		f          Flags
	}{
		"manifest urls and allowlist digest": {
			file: "tee-only",
			want: urls.Name,
			f: Flags{
				Boot:    pinValues(t, urls, "boot"),
				Cluster: pinValues(t, urls, "cluster"),
				Policy:  pinValues(t, urls, "policy"),
			},
		},
		"manifest digest": {
			file: "tee-only",
			want: "schema-valid-ungrounded",
			f: Flags{
				Cluster: pinValues(t, cases["schema-valid-ungrounded"], "cluster"),
			},
		},
		"allowlist digest": {
			file: "tee-only",
			want: "mixed-set-pins",
			f: Flags{
				Policy: pinValues(t, cases["mixed-set-pins"], "policy"),
			},
		},
		"delegated with active history": {
			file: "all-channels",
			want: "all-delegated-active",
			f:    delegatedActive,
		},
		"omitted": {
			file: "all-channels",
			want: "tee-only",
			f:    allThree("omit"),
		},
		"a flag drops the history of the file": {
			file: "all-delegated-active",
			want: "mixed-set-pins",
			f: Flags{
				Policy: pinValues(t, cases["mixed-set-pins"], "policy"),
			},
		},
	}
	for name, tt := range tests {
		p, canonical, err := buildOver(cases, tt.file, tt.f)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if jcs.RequireCanonical(canonical) != nil || !reflect.DeepEqual(mustParse(t, canonical), p) {
			t.Errorf("%s: the bytes are not the canonical form of the policy", name)
		}
		file, want := mustParse(t, cases[tt.file].Input), mustParse(t, cases[tt.want].Input)
		if !reflect.DeepEqual(p.TEE, file.TEE) || !reflect.DeepEqual(p.Operator, file.Operator) {
			t.Errorf("%s: a check without a flag differs from the file", name)
		}
		if !reflect.DeepEqual(p.Boot, pick(tt.f.Boot, want.Boot, file.Boot)) ||
			!reflect.DeepEqual(p.Cluster, pick(tt.f.Cluster, want.Cluster, file.Cluster)) ||
			!reflect.DeepEqual(p.Workload, pick(tt.f.Policy, want.Workload, file.Workload)) {
			t.Errorf("%s: a flag check differs from the case", name)
		}
	}
}

// pick returns fromCase when its flag was given, else fromFile.
func pick[C any](values []string, fromCase, fromFile C) C {
	if len(values) > 0 {
		return fromCase
	}
	return fromFile
}

func TestBuildRefusals(t *testing.T) {
	cases := policyCases(t)
	invalid := cases["invalid-history"]
	tests := map[string]struct {
		file, errorPrefix string
		f                 Flags
	}{
		"boot-missing-operator": {
			file:        "tee-only",
			errorPrefix: "check flags over --policy-file:",
			f:           Flags{Boot: []string{"operator"}},
		},
		"c8s-missing-operator": {
			file:        "tee-only",
			errorPrefix: "check flags over --policy-file:",
			f:           Flags{Cluster: []string{"operator"}},
		},
		"allowlist-missing-operator": {
			file:        "tee-only",
			errorPrefix: "check flags over --policy-file:",
			f:           Flags{Policy: []string{"operator"}},
		},
		"allowlist-url-and-digest": {
			file:        "tee-only",
			errorPrefix: "--policy:",
			f:           Flags{Policy: pinValues(t, cases["allowlist-url-and-digest"], "policy")},
		},
		"allowlist-url-among-digests": {
			file:        "tee-only",
			errorPrefix: "--policy:",
			f:           Flags{Policy: pinValues(t, cases["allowlist-url-among-digests"], "policy")},
		},
		"non-https-pin": {
			file:        "tee-only",
			errorPrefix: "--cluster:",
			f:           Flags{Cluster: pinValues(t, cases["non-https-pin"], "cluster")},
		},
		"invalid-history": {
			file:        "tee-only",
			errorPrefix: "check flags over --policy-file: verify policy: checks.policy: history:",
			f: Flags{
				Policy:        pinValues(t, invalid, "policy"),
				PolicyHistory: checkOfCase(t, invalid, "policy").History,
			},
		},
		"an invalid UTF-8 url": {
			file:        "tee-only",
			errorPrefix: "--boot: cannot encode the check",
			f:           Flags{Boot: []string{"https://r.example/\xff#" + digest}},
		},
		"history on a check omitted in the file": {
			file:        "tee-only",
			errorPrefix: "--policy-history: checks.policy is omitted",
			f:           Flags{PolicyHistory: "strict"},
		},
		"history on a check omitted by a flag": {
			file:        "tee-only",
			errorPrefix: "--policy-history: checks.policy is omitted",
			f: Flags{
				Policy:        []string{"omit"},
				PolicyHistory: "strict",
			},
		},
		"upper-case history": {
			file:        "tee-only",
			errorPrefix: "check flags over --policy-file: verify policy: checks.policy: history:",
			f: Flags{
				Policy:        []string{pin},
				PolicyHistory: "Strict",
			},
		},
		"no policy file": {
			file:        "",
			errorPrefix: "--policy-file: required",
			f:           allThree("omit"),
		},
		"unreadable file": {
			file:        "secret-path",
			errorPrefix: "--policy-file: cannot read the file",
			f:           allThree("omit"),
		},
		"a refused file with flags that would repair it": {
			file:        "boot-missing-operator",
			errorPrefix: "--policy-file:",
			f:           Flags{Boot: []string{"omit"}},
		},
	}
	for name, tt := range tests {
		_, _, err := buildOver(cases, tt.file, tt.f)
		if err == nil || !strings.HasPrefix(err.Error(), tt.errorPrefix) || quotesAValue(err, tt.f) || strings.Contains(err.Error(), "secret-path") {
			t.Errorf("%s: accepted, refused by another rule, or the error quotes a value: %v", name, err)
		}
	}
}

// quotesAValue reports whether err holds a value of f other than a mode word.
func quotesAValue(err error, f Flags) bool {
	for _, v := range slices.Concat([]string{f.PolicyHistory}, f.Boot, f.Cluster, f.Policy) {
		if v != "" && !isMode(v) && strings.Contains(err.Error(), v) {
			return true
		}
	}
	return false
}

func TestPolicyHistoryChangesOnlyTheHistory(t *testing.T) {
	cases := policyCases(t)
	file := mustParse(t, cases["all-channels"].Input).Workload.(policy.WorkloadChannel)
	other := policy.HistoryActive
	if file.History == policy.HistoryActive {
		other = policy.HistoryStrict
	}
	p, _, err := buildOver(cases, "all-channels", Flags{PolicyHistory: string(other)})
	if err != nil {
		t.Fatal(err)
	}
	file.History = other
	if !reflect.DeepEqual(p.Workload, file) {
		t.Error("history flag changes more than the history")
	}
}
