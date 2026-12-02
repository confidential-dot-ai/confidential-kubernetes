package kataguest

import (
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/initdata"
)

const testConfig = "schemaVersion: c8s-ta/v1\n"

func TestDocument(t *testing.T) {
	policy, err := TunePolicy(rawPolicy, testImage, DefaultTaskDir, false)
	if err != nil {
		t.Fatal(err)
	}
	for family, algorithm := range map[teetypes.Family]string{
		teetypes.FamilyTDX: initdata.AlgorithmTDX, teetypes.FamilySNP: initdata.AlgorithmSNP,
	} {
		document, err := Document([]byte(testConfig), []byte(policy), family)
		if err != nil {
			t.Fatalf("%s: %v", family, err)
		}
		config, declared, err := initdata.Read(document)
		if err != nil || string(config) != testConfig || declared != algorithm {
			t.Fatalf("%s: read back %q under %q: %v", family, config, declared, err)
		}
	}
	// What a literal string cannot carry is escaped; Document itself checks
	// that both entries read back byte for byte.
	for name, extra := range map[string]string{"a literal terminator": "'''", "a carriage return": "a\rb", "a quote and backslash": `"\`} {
		if _, err := Document([]byte(testConfig), []byte(policy+"# "+extra+"\n"), teetypes.FamilyTDX); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, input := range map[string][2]string{
		"invalid UTF-8":     {testConfig + "note: \xff\n", policy},
		"no policy package": {testConfig, "allow := true\n"},
		"another schema":    {"schemaVersion: other\n", policy},
	} {
		if _, err := Document([]byte(input[0]), []byte(input[1]), teetypes.FamilyTDX); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
