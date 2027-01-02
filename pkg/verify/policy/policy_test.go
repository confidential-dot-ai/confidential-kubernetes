package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

const (
	testKey     = `"-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8P2Bfur07i0inqHcfZ/5WUx/8gIK\nT5CjUsb+ySgphKjlqPSexqcz3mDwrWhF4bx6A7j3E/KC9c6hWdzD28+BWg==\n-----END PUBLIC KEY-----\n"`
	floor       = `{"bootloader":1,"microcode":2,"snp":3,"tee":4}`
	testTEE     = `{"platforms":["tdx","snp"],"snp_min_tcb":{"genoa":` + floor + `,"milan":` + floor + `,"turin":{"bootloader":1,"fmc":5,"microcode":2,"snp":3,"tee":4}},"tdx_tcb_statuses":["UpToDate","OutOfDate"]}`
	keysOp      = `{"id":"ops","keys":[` + testKey + `],"mode":"set"}`
	validPolicy = `{"checks":{"boot":{"mode":"omit"},"cluster":{"mode":"omit"},"operator":` + keysOp + `,"policy":{"mode":"omit"},"tee":` + testTEE + `},"schema":"c8s.verify-policy/v1"}`
	identities  = `"identities":[{"url":"https://a.example"},{"url":"https://b.example/x"}]`
)

func TestParse(t *testing.T) {
	p, err := Parse([]byte(validPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if p.TEE.SNPMinTCB.Turin.FMC != 5 || p.TEE.SNPMinTCB.Genoa.TEE != 4 || p.TEE.TDXTCBStatuses[1] != TDXOutOfDate {
		t.Error("tee floors or statuses differ from the document")
	}
	if keys, ok := p.Operator.(OperatorKeys); !ok || keys.ID != "ops" || !strings.HasPrefix(keys.Keys[0], "-----BEGIN") || keys.MinChainSeq != nil {
		t.Error("operator is not the pinned keys")
	}
	if _, ok := p.Boot.(Omitted); !ok {
		t.Error("boot is not omitted")
	}
	p, err = Parse([]byte(strings.Replace(validPolicy, `"id":"ops","keys":[`+testKey+`]`, identities+`,"min_chain_seq":9007199254740991`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if ids, ok := p.Operator.(OperatorIdentities); !ok || ids.MinChainSeq == nil || *ids.MinChainSeq != 1<<53-1 || len(ids.Identities) != 2 {
		t.Error("identities or chain floor differ from the document")
	}
}

func TestParseEdits(t *testing.T) {
	tests := []struct {
		name, old, new string
		ok             bool
	}{
		{"spaces and newlines", `{"checks":{`, "{\n  \"checks\" : {\n", true},
		{"tdx only", testTEE, `{"platforms":["tdx"],"tdx_tcb_statuses":["UpToDate"]}`, true},
		{"snp only", `"platforms":["tdx","snp"]`, `"platforms":["snp"]`, true},
		{"snp only without statuses", testTEE, `{"platforms":["snp"],"snp_min_tcb":{"genoa":` + floor + `}}`, true},
		{"floor byte 255", `"fmc":5`, `"fmc":255`, true},
		{"operator omitted", keysOp, `{"mode":"omit"}`, true},
		{"identities", `"id":"ops","keys":[` + testKey + `]`, identities, true},
		{"chain floor 0", `"mode":"set"`, `"min_chain_seq":0,"mode":"set"`, true},
		{"chain floor at the JSON integer limit", `"mode":"set"`, `"min_chain_seq":9007199254740991,"mode":"set"`, true},
		{"missing check", `"boot":{"mode":"omit"},`, ``, false},
		{"null boot", `"boot":{"mode":"omit"}`, `"boot":null`, false},
		{"null cluster", `"cluster":{"mode":"omit"}`, `"cluster":null`, false},
		{"null policy", `"policy":{"mode":"omit"}`, `"policy":null`, false},
		{"null checks", validPolicy, `{"checks":null,"schema":"c8s.verify-policy/v1"}`, false},
		{"unknown check", `"boot":`, `"c8s":{"mode":"omit"},"boot":`, false},
		{"unknown top-level field", `"schema"`, `"target":"x","schema"`, false},
		{"unknown floor field", `"genoa":{`, `"genoa":{"x":1,`, false},
		{"upper-case field", `"platforms"`, `"Platforms"`, false},
		{"duplicate key", `"boot":{"mode":"omit"}`, `"boot":{"mode":"omit"},"boot":{"mode":"omit"}`, false},
		{"other schema", `verify-policy/v1`, `verify-policy/v2`, false},
		{"unknown boot mode", `"boot":{"mode":"omit"}`, `"boot":{"mode":"bogus"}`, false},
		{"omit with a field", `"boot":{"mode":"omit"}`, `"boot":{"mode":"omit","refs":[]}`, false},
		{"null tee", testTEE, `null`, false},
		{"null platforms", `["tdx","snp"]`, `null`, false},
		{"empty platforms", `["tdx","snp"]`, `[]`, false},
		{"duplicate platform", `["tdx","snp"]`, `["tdx","tdx"]`, false},
		{"unknown platform", `["tdx","snp"]`, `["tdx","sev"]`, false},
		{"tdx without statuses", `,"tdx_tcb_statuses":["UpToDate","OutOfDate"]`, ``, false},
		{"null statuses", `["UpToDate","OutOfDate"]`, `null`, false},
		{"empty statuses", `["UpToDate","OutOfDate"]`, `[]`, false},
		{"unknown status", `"UpToDate",`, `"Revoked",`, false},
		{"unknown status without tdx", testTEE, `{"platforms":["snp"],"snp_min_tcb":{"genoa":` + floor + `},"tdx_tcb_statuses":["Revoked"]}`, false},
		{"duplicate status", `"OutOfDate"]`, `"UpToDate"]`, false},
		{"snp without floors", testTEE, `{"platforms":["snp"]}`, false},
		{"null floors", testTEE, `{"platforms":["snp"],"snp_min_tcb":null}`, false},
		{"empty floors", testTEE, `{"platforms":["snp"],"snp_min_tcb":{}}`, false},
		{"null milan", `"milan":` + floor, `"milan":null`, false},
		{"turin without fmc", `"fmc":5,`, ``, false},
		{"genoa with fmc", `"genoa":{`, `"genoa":{"fmc":5,`, false},
		{"floor byte 256", `"fmc":5`, `"fmc":256`, false},
		{"negative floor byte", `"fmc":5`, `"fmc":-1`, false},
		{"missing floor byte", `"genoa":{"bootloader":1,`, `"genoa":{`, false},
		{"null operator", keysOp, `null`, false},
		{"unknown operator mode", `"mode":"set"`, `"mode":"operator"`, false},
		{"omit with keys", keysOp, `{"keys":[` + testKey + `],"mode":"omit"}`, false},
		{"keys and identities", `"mode":"set"`, identities + `,"mode":"set"`, false},
		{"identities and id", `"keys":[` + testKey + `]`, identities, false},
		{"keys without id", `"id":"ops",`, ``, false},
		{"empty id", `"id":"ops"`, `"id":""`, false},
		{"null keys", `[` + testKey + `]`, `null`, false},
		{"empty keys", `[` + testKey + `]`, `[]`, false},
		{"duplicate key text", `[` + testKey + `]`, `[` + testKey + `,` + testKey + `]`, false},
		{"unarmored key", `[` + testKey + `]`, `["MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"]`, false},
		{"neither keys nor identities", `"id":"ops","keys":[` + testKey + `],`, ``, false},
		{"null identities", `"id":"ops","keys":[` + testKey + `]`, `"identities":null`, false},
		{"empty identities", `"id":"ops","keys":[` + testKey + `]`, `"identities":[]`, false},
		{"http identity", `"id":"ops","keys":[` + testKey + `]`, `"identities":[{"url":"http://a.example"}]`, false},
		{"identity with a no-break space", `"id":"ops","keys":[` + testKey + `]`, "\"identities\":[{\"url\":\"https://a.example/a\u00a0b\"}]", false},
		{"duplicate identity", `"id":"ops","keys":[` + testKey + `]`, `"identities":[{"url":"https://a.example"},{"url":"https://a.example"}]`, false},
		{"null chain floor", `"mode":"set"`, `"min_chain_seq":null,"mode":"set"`, false},
		{"negative chain floor", `"mode":"set"`, `"min_chain_seq":-1,"mode":"set"`, false},
		{"chain floor above the JSON integer limit", `"mode":"set"`, `"min_chain_seq":9007199254740992,"mode":"set"`, false},
	}
	for _, tt := range tests {
		if strings.Count(validPolicy, tt.old) != 1 {
			t.Fatalf("%s: edit does not apply once", tt.name)
		}
		_, err := Parse([]byte(strings.Replace(validPolicy, tt.old, tt.new, 1)))
		if (err == nil) != tt.ok {
			t.Errorf("%s: accepted is %t, want %t: %v", tt.name, err == nil, tt.ok, err)
		}
	}
}

func TestParseSizeCap(t *testing.T) {
	padded := validPolicy + strings.Repeat(" ", maxPolicyBytes-len(validPolicy))
	if _, err := Parse([]byte(padded)); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte(padded + "x")); !errors.Is(err, jcs.ErrTooLarge) {
		t.Fatalf("got %v, want %v", err, jcs.ErrTooLarge)
	}
}

func TestParseErrorNamesFieldNotValue(t *testing.T) {
	secret := "http://operator-secret.example"
	_, err := Parse([]byte(strings.Replace(validPolicy, `"id":"ops","keys":[`+testKey+`]`, `"identities":[{"url":"`+secret+`"}]`, 1)))
	if err == nil || !strings.Contains(err.Error(), "checks.operator: identities: [0]: invalid") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("error %q does not name only the field", err)
	}
}
