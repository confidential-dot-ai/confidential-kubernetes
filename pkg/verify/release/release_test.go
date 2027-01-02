package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// Bump: copy test-vectors/proof-schemas.json of github.com/confidential-dot-ai/attestation-spec@0c56475593261e5c5c97decb8aa2ac47d0c2f415 to testdata/, then update this digest and the cases in schemaTests.
const proofSchemasSHA256 = "4760ca50286cc5c68af8ebff6216ac6d1948a4e5f929ef93b4e0a2072090d067"

const (
	bootSchemaFile      = "boot-manifest.schema.json"
	releaseSchemaFile   = "release-manifest.schema.json"
	allowlistSchemaFile = "allowlist-manifest.schema.json"
	operatorSchemaFile  = "operator-identity.schema.json"
)

// schemaTest is one schema's parser and spec case names, and the edits, null members and size cap applied to its valid case.
type schemaTest struct {
	parse func([]byte) (any, error)
	cases []string
	valid string
	edits map[string]documentEdit
	nulls []string
	cap   sizeCap
}

type sizeCap struct {
	path     string
	prefix   string
	maxBytes int
}

var schemaTests = map[string]schemaTest{
	bootSchemaFile: {
		parse: anyDocument(ParseBootManifest),
		cases: []string{"boot-snp-empty", "boot-ta", "boot-ta-driver", "boot-worker", "boot-worker-missing-driver"},
		valid: "boot-ta",
		edits: bootEdits,
		nulls: []string{"source", "tdx", "snp", "snp.measurements"},
		cap:   sizeCap{"kernel_version", "6.12.", 64 << 10},
	},
	releaseSchemaFile: {
		parse: anyDocument(ParseReleaseManifest),
		cases: []string{"release-invalid-version", "release-missing-ta-boot-ref", "release-per-role"},
		valid: "release-per-role",
		edits: releaseEdits,
		nulls: []string{"source", "boot_refs", "boot_refs.ta", "boot_refs.worker", "rootfs", "rootfs.ta", "rootfs.worker", "component_set"},
		cap:   sizeCap{"component_set.url", "https://releases.example/", 16 << 10},
	},
	allowlistSchemaFile: {
		parse: anyDocument(ParseAllowlistManifest),
		cases: []string{"allowlist-by-reference", "allowlist-embedded-measurement", "allowlist-embedded-release"},
		valid: "allowlist-by-reference",
		edits: allowlistEdits,
		nulls: []string{"source", "c8s_ref"},
		cap:   sizeCap{"product", "c8s-", 16 << 10},
	},
	operatorSchemaFile: {
		parse: anyDocument(ParseOperatorIdentity),
		cases: []string{"operator-es256-shape", "operator-wrong-alg"},
		valid: "operator-es256-shape",
		edits: operatorEdits,
		nulls: []string{"keys"},
		cap:   sizeCap{"display_name", "Operator ", 64 << 10},
	},
}

const (
	verticalTab   = "\v"
	noBreakSpace  = "\u00a0"
	byteOrderMark = "\ufeff"
)

type schemaCase struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected bool            `json:"expected"`
}

// specCases returns the pinned cases of one schema by name, with canonical inputs.
func specCases(t *testing.T, schema string) map[string]schemaCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "proof-schemas.json"))
	if err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(data); hex.EncodeToString(digest[:]) != proofSchemasSHA256 {
		t.Fatal("testdata/proof-schemas.json does not match its pinned SHA-256")
	}
	var vectors struct {
		Cases []schemaCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal("testdata/proof-schemas.json does not decode")
	}
	cases := map[string]schemaCase{}
	for _, tc := range vectors.Cases {
		if tc.Schema == schema {
			if tc.Input, err = jcs.Canonicalize(tc.Input); err != nil {
				t.Fatal(err)
			}
			cases[tc.Name] = tc
		}
	}
	if names := slices.Sorted(maps.Keys(cases)); !slices.Equal(names, schemaTests[schema].cases) {
		t.Fatalf("%s cases are %q, want %q", schema, names, schemaTests[schema].cases)
	}
	return cases
}

// anyDocument adapts a parser so one test can run the cases of every schema.
func anyDocument[T any](parse func([]byte) (T, error)) func([]byte) (any, error) {
	return func(raw []byte) (any, error) {
		return parse(raw)
	}
}

func TestSpecSchemaVectors(t *testing.T) {
	for schema, st := range schemaTests {
		for name, tc := range specCases(t, schema) {
			t.Run(name, func(t *testing.T) {
				doc, err := st.parse(tc.Input)
				if (err == nil) != tc.Expected {
					t.Fatalf("accepted = %t, want %t (%v)", err == nil, tc.Expected, err)
				}
				if reflect.ValueOf(doc).IsZero() == (err == nil) {
					t.Fatal("the document is zero on success or set on error")
				}
				if encoded, _ := jcs.Marshal(doc); err == nil && !bytes.Equal(encoded, tc.Input) {
					t.Fatal("the parsed document does not encode to its input")
				}
			})
		}
	}
}

type documentEdit struct {
	path   string
	value  any
	accept bool
}

var releaseEdits = map[string]documentEdit{
	"version without v":           {"version", "1.2.3", true},
	"version with trailing text":  {"version", "v1.2.3 x", false},
	"empty schema":                {"schema", "", false},
	"schema v2":                   {"schema", "c8s.release-manifest/v2", false},
	"41-hex commit":               {"source.commit", strings.Repeat("a", 41), false},
	"uppercase commit":            {"source.commit", strings.Repeat("A", 40), false},
	"repo with a space":           {"source.repo", "github.com/owner/a repo", false},
	"repo with a no-break space":  {"source.repo", "github.com/owner/a" + noBreakSpace + "repo", false},
	"untagged boot manifest hash": {"boot_refs.ta.sha256", strings.Repeat("ab", 32), false},
	"untagged TA root hash":       {"rootfs.ta.verity_roothash", strings.Repeat("ab", 32), false},
	"untagged worker root hash":   {"rootfs.worker.verity_roothash", strings.Repeat("ab", 32), false},
	"http component set":          {"component_set.url", "http://releases.example/c8s-components.json", false},
	"uppercase https scheme":      {"component_set.url", "HTTPS://releases.example/c8s-components.json", false},
	"url with an IPv6 host":       {"boot_refs.ta.url", "https://[2001:db8::1]/boot-ta.json", true},
	"url with a port":             {"boot_refs.ta.url", "https://releases.example:8443/boot-ta.json", true},
	"url with a no-break space":   {"boot_refs.worker.url", "https://releases.example/a" + noBreakSpace + "b", false},
	"url with a vertical tab":     {"boot_refs.worker.url", "https://releases.example/a" + verticalTab + "b", false},
	"url with a byte order mark":  {"boot_refs.worker.url", "https://releases.example/a" + byteOrderMark + "b", false},
	"url with a backslash":        {"boot_refs.worker.url", `https://releases.example/a\b`, false},
}

func TestEditedDocuments(t *testing.T) {
	for schema, st := range schemaTests {
		valid := validInput(t, schema)
		for name, tc := range st.edits {
			t.Run(schema+"/"+name, func(t *testing.T) {
				if _, err := st.parse(edited(t, valid, tc.path, tc.value)); (err == nil) != tc.accept {
					t.Fatalf("accepted = %t, want %t (%v)", err == nil, tc.accept, err)
				}
			})
		}
	}
}

func TestNullMembersRefused(t *testing.T) {
	for schema, st := range schemaTests {
		valid := validInput(t, schema)
		for _, path := range st.nulls {
			if _, err := st.parse(edited(t, valid, path, nil)); err == nil {
				t.Errorf("%s: null %s accepted", schema, path)
			}
		}
	}
}

// validInput returns the canonical input of schema's valid case.
func validInput(t *testing.T, schema string) []byte {
	t.Helper()
	return specCases(t, schema)[schemaTests[schema].valid].Input
}

// edited returns raw with the member at the dotted path set to value, in canonical form.
func edited(t *testing.T, raw []byte, path string, value any) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	keys := strings.Split(path, ".")
	object := doc
	for _, key := range keys[:len(keys)-1] {
		object = object[key].(map[string]any)
	}
	object[keys[len(keys)-1]] = value
	out, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
