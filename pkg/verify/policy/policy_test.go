package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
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

// Spec vector digest at attestation-spec 0c56475593261e5c5c97decb8aa2ac47d0c2f415; bump by copying
// test-vectors/verdict-schemas.json from a newer commit, then update its SHA-256 and the case count.
const (
	verdictSchemasSHA256 = "191519893d27ec8e200e433de9bfa655d89f247dd806165cfc33bede273a0c70"
	policySchemaCases    = 60
)

type schemaCase struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected bool            `json:"expected"`
}

func readSchemaCases(t *testing.T) []schemaCase {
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
	return file.Cases
}

func TestParseSchemaVectors(t *testing.T) {
	ran := 0
	for _, c := range readSchemaCases(t) {
		if c.Schema != "verify-policy.schema.json" {
			continue
		}
		ran++
		if _, err := Parse(c.Input); (err == nil) != c.Expected {
			t.Errorf("%s: accepted is %t, want %t", c.Name, err == nil, c.Expected)
		}
	}
	if ran != policySchemaCases {
		t.Fatalf("ran %d policy schema cases, want %d", ran, policySchemaCases)
	}
}

const (
	omitted   = `{"mode":"omit"}`
	sha       = `"sha256:` + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `"`
	h384      = `"` + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `"`
	channel   = `"mode":"signed_channel","semver_range":"^1.2.0","sigstore_workflow":"https://github.com/o/r/.github/workflows/r.yml","url_prefix":"https://r.example/"`
	inlineTDX = `{"mrtd":` + h384 + `,"rtmr1":` + h384 + `,"rtmr2":` + h384 + `}`
	setBoot   = `{"mode":"set","refs":[{"sha256":` + sha + `,"url":"https://r.example/b"},{"name":"boot-ta","snp":{"measurements":[` + h384 + `]},"tdx":` + inlineTDX + `}]}`
	setC8s    = `{"mode":"set","refs":[{"sha256":` + sha + `},{"component_set_sha256":` + sha + `,"ta_rootfs":` + sha + `,"worker_rootfs":` + sha + `}]}`
	setAllow  = `{"history":"active","mode":"set","refs":[{"sha256":` + sha + `}]}`
)

var releasePolicy = policyWith(setBoot, setC8s, setAllow, keysOp)

func policyWith(boot, cluster, workload, operator string) string {
	return `{"checks":{"boot":` + boot + `,"cluster":` + cluster + `,"operator":` + operator + `,"policy":` + workload + `,"tee":` + testTEE + `},"schema":"c8s.verify-policy/v1"}`
}

func TestParseReleaseChecks(t *testing.T) {
	p, err := Parse([]byte(releasePolicy))
	if err != nil {
		t.Fatal(err)
	}
	boot, _ := p.Boot.(BootSet)
	cluster, _ := p.Cluster.(ClusterSet)
	workload, _ := p.Workload.(WorkloadSet)
	if len(boot.Manifests) != 1 || len(boot.Inline) != 1 || len(cluster.Manifests) != 1 || len(cluster.Inline) != 1 || workload.History != HistoryActive {
		t.Error("set refs or history differ from the document")
	}
}

func TestParseInlineBootWithOnePlatform(t *testing.T) {
	for name, dropped := range map[string]string{
		"tdx only": `,"snp":{"measurements":[` + h384 + `]}`,
		"snp only": `,"tdx":` + inlineTDX,
	} {
		p, err := Parse([]byte(strings.Replace(releasePolicy, dropped, "", 1)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if pin := p.Boot.(BootSet).Inline[0]; (pin.TDX == nil) == (pin.SNP == nil) {
			t.Errorf("%s: want exactly one platform pinned", name)
		}
	}
}

func TestParseWorkloadHistoryDefaultsToStrict(t *testing.T) {
	for mode, workload := range map[string]string{
		"operator":       `{"mode":"operator"}`,
		"set":            `{"mode":"set","refs":[{"sha256":` + sha + `}]}`,
		"signed_channel": `{"channel":"stable","product":"p",` + channel + `}`,
	} {
		p, err := Parse([]byte(policyWith(omitted, omitted, workload, keysOp)))
		if err != nil || historyOf(p.Workload) != HistoryStrict {
			t.Errorf("%s: an absent history is not strict: %v", mode, err)
		}
	}
}

func historyOf(w WorkloadCheck) History {
	switch w := w.(type) {
	case WorkloadDelegated:
		return w.History
	case WorkloadSet:
		return w.History
	case WorkloadChannel:
		return w.History
	}
	return ""
}

func TestParseRefusesReleaseEdits(t *testing.T) {
	tests := []struct{ name, old, new string }{
		{"null boot refs", setBoot, `{"mode":"set","refs":null}`},
		{"null refs element", `"refs":[{"sha256":` + sha + `}]}`, `"refs":[null]}`},
		{"null inline tdx", `"tdx":` + inlineTDX, `"tdx":null`},
		{"null inline snp", `"snp":{"measurements":[` + h384 + `]},`, `"snp":null,`},
		{"null measurements", `"measurements":[` + h384 + `]`, `"measurements":null`},
		{"null cluster refs", setC8s, `{"mode":"set","refs":null}`},
		{"null policy refs", `"mode":"set","refs":[{"sha256":` + sha + `}]}`, `"mode":"set","refs":null}`},
		{"null allowed names", setBoot, `{"allowed_names":null,` + channel + `}`},
		{"unknown allowed name", setBoot, `{"allowed_names":["boot-gpu"],` + channel + `}`},
		{"inline boot without measurements", `,"snp":{"measurements":[` + h384 + `]},"tdx":` + inlineTDX, ``},
		{"history on boot", setBoot, `{"history":"strict","mode":"operator"}`},
		{"history on omitted policy", setAllow, `{"history":"strict","mode":"omit"}`},
		{"repeated boot ref", setBoot, `{"mode":"set","refs":[{"sha256":` + sha + `},{"sha256":` + sha + `}]}`},
		{"short mrtd", `"mrtd":` + h384, `"mrtd":"00"`},
		{"short rtmr1", `"rtmr1":` + h384, `"rtmr1":"00"`},
		{"short rtmr2", `"rtmr2":` + h384, `"rtmr2":"00"`},
		{"short snp measurement", `"measurements":[` + h384 + `]`, `"measurements":["00"]`},
		{"unknown boot name", `"name":"boot-ta"`, `"name":"boot-gpu"`},
		{"untagged manifest digest", `{"sha256":` + sha + `,"url"`, `{"sha256":"00","url"`},
		{"short ta rootfs", `"ta_rootfs":` + sha, `"ta_rootfs":"sha256:00"`},
		{"short worker rootfs", `"worker_rootfs":` + sha, `"worker_rootfs":"sha256:00"`},
		{"short component set", `"component_set_sha256":` + sha, `"component_set_sha256":"sha256:00"`},
		{"untagged policy ref", `"refs":[{"sha256":` + sha + `}]}`, `"refs":[{"sha256":"00"}]}`},
		{"http url prefix", setC8s, `{` + strings.Replace(channel, "https://r.example/", "http://r.example/", 1) + `}`},
		{"http sigstore workflow", setC8s, `{` + strings.Replace(channel, "https://github.com", "http://github.com", 1) + `}`},
		{"empty product", setAllow, `{"channel":"stable","product":"",` + channel + `}`},
		{"empty channel", setAllow, `{"channel":"","product":"p",` + channel + `}`},
	}
	for _, tt := range tests {
		if strings.Count(releasePolicy, tt.old) != 1 {
			t.Fatalf("%s: edit does not apply once", tt.name)
		}
		if _, err := Parse([]byte(strings.Replace(releasePolicy, tt.old, tt.new, 1))); err == nil {
			t.Errorf("%s: accepted", tt.name)
		}
	}
}
