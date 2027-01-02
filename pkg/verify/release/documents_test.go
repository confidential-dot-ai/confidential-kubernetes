package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

var hex384A, hex384B = strings.Repeat("a", 96), strings.Repeat("b", 96)

var bootEdits = map[string]documentEdit{
	"schema v2":                 {"schema", "confos.boot-manifest/v2", false},
	"unknown name":              {"name", "boot-gpu", false},
	"empty driver version":      {"nvidia_driver_version", "", false},
	"empty kernel version":      {"kernel_version", "", false},
	"prerelease and build":      {"version", "1.2.3-rc.1+build.5", true},
	"two-part version":          {"version", "1.2", false},
	"short commit":              {"source.commit", "abc", false},
	"short mrtd":                {"tdx.mrtd", hex384A[1:], false},
	"uppercase rtmr1":           {"tdx.rtmr1", strings.ToUpper(hex384A), false},
	"97-hex rtmr2":              {"tdx.rtmr2", hex384A + "a", false},
	"unknown TDX register":      {"tdx.rtmr3", hex384A, false},
	"two SNP measurements":      {"snp.measurements", []any{hex384A, hex384B}, true},
	"uppercase SNP measurement": {"snp.measurements", []any{hex384A, strings.ToUpper(hex384B)}, false},
	"null SNP measurement":      {"snp.measurements", []any{nil}, false},
}

var allowlistEdits = map[string]documentEdit{
	"empty product":               {"product", "", false},
	"empty channel":               {"channel", "", false},
	"two-part version":            {"version", "1.2", false},
	"single-segment repo":         {"source.repo", "c8s", false},
	"http c8s release manifest":   {"c8s_ref.url", "http://releases.example/c8s-release.json", false},
	"untagged c8s release digest": {"c8s_ref.sha256", strings.Repeat("ab", 32), false},
	"http allowlist":              {"allowlist_url", "http://releases.example/allowlist.json", false},
	"untagged allowlist digest":   {"allowlist_sha256", strings.Repeat("ab", 32), false},
	"65-hex allowlist digest":     {"allowlist_sha256", "sha256:" + strings.Repeat("a", 65), false},
	"uppercase allowlist digest":  {"allowlist_sha256", "sha256:" + strings.Repeat("A", 64), false},
	"allowlist URL with userinfo": {"allowlist_url", "https://u@releases.example/allowlist.json", false},
	"version with a trailing LF":  {"version", "1.2.3\n", false},
	"schema v2":                   {"schema", "c8s.allowlist-manifest/v2", false},
}

var operatorEdits = map[string]documentEdit{
	"empty id":           {"id", "", false},
	"empty display name": {"display_name", "", false},
	"schema v2":          {"schema", "c8s.operator-identity/v2", false},
	"no keys":            {"keys", []any{}, false},
	"null key":           {"keys", []any{nil}, false},
	"unknown member":     {"keys_url", "https://operator.example/keys", false},
}

var operatorKeyEdits = map[string]documentEdit{
	"empty kid":               {"kid", "", false},
	"ES384":                   {"alg", "ES384", false},
	"date without a time":     {"not_before", "2026-01-02", false},
	"month 13":                {"not_after", "2026-13-02T03:04:05Z", false},
	"lowercase, second 60":    {"not_after", "2026-01-02t03:04:60z", true},
	"time with trailing text": {"not_after", "2026-01-02T03:04:05Z x", false},
	"offset and fraction":     {"not_after", "2026-01-02T03:04:05.5+01:00", true},
	"PEM without an end line": {"public_key_pem", "-----BEGIN PUBLIC KEY-----\nAAAA\n", false},
	"PEM with a blank line":   {"public_key_pem", "-----BEGIN PUBLIC KEY-----\n\nAAAA\n-----END PUBLIC KEY-----\n", false},
	"CRLF PEM":                {"public_key_pem", "-----BEGIN PUBLIC KEY-----\r\nAAAA\r\n-----END PUBLIC KEY-----\r\n", true},
}

func TestEditedOperatorKeys(t *testing.T) {
	valid := validInput(t, operatorSchemaFile)
	for name, tc := range operatorKeyEdits {
		t.Run(name, func(t *testing.T) {
			key := firstKeyWith(t, valid, tc.path, tc.value)
			if _, err := ParseOperatorIdentity(edited(t, valid, "keys", []any{key})); (err == nil) != tc.accept {
				t.Fatalf("accepted = %t, want %t (%v)", err == nil, tc.accept, err)
			}
		})
	}
}

func TestOperatorKeysAreDistinct(t *testing.T) {
	valid := validInput(t, operatorSchemaFile)
	second, third := firstKeyWith(t, valid, "not_before", "2020-01-01T00:00:00Z"), firstKeyWith(t, valid, "not_after", "2099-12-31T23:59:59Z")
	if _, err := ParseOperatorIdentity(edited(t, valid, "keys", []any{second, third})); err != nil {
		t.Fatalf("two keys with one kid and different validity are refused: %v", err)
	}
	if _, err := ParseOperatorIdentity(edited(t, valid, "keys", []any{second, second})); err == nil {
		t.Fatal("a repeated key is accepted")
	}
}

func TestNonCanonicalManifestsRefused(t *testing.T) {
	for _, schema := range []string{bootSchemaFile, releaseSchemaFile, allowlistSchemaFile} {
		if _, err := schemaTests[schema].parse(indented(t, validInput(t, schema))); !errors.Is(err, jcs.ErrNotCanonical) {
			t.Errorf("%s: an indented manifest: %v, want jcs.ErrNotCanonical", schema, err)
		}
	}
}

func TestOperatorIdentityInAnyLayout(t *testing.T) {
	want, err := ParseOperatorIdentity(validInput(t, operatorSchemaFile))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(want, "", "  ") // members in struct order, not sorted
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseOperatorIdentity(raw); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("an indented identity in struct member order parses to %+v, %v", got, err)
	}
	withSecondID := append([]byte(`{"id":"other",`), raw[1:]...)
	if _, err := ParseOperatorIdentity(withSecondID); err == nil {
		t.Fatal("a repeated id member is accepted")
	}
	if _, err := ParseOperatorIdentity(append(bytes.Repeat([]byte(" "), maxOperatorIdentityBytes), raw...)); !errors.Is(err, jcs.ErrTooLarge) {
		t.Fatalf("an identity padded over the cap: %v, want jcs.ErrTooLarge", err)
	}
}

func TestSizeCaps(t *testing.T) {
	for schema, st := range schemaTests {
		t.Run(schema, func(t *testing.T) {
			valid, tc := validInput(t, schema), st.cap
			// padded(n) is one byte longer than padded(n-1).
			padded := func(n int) []byte {
				return edited(t, valid, tc.path, tc.prefix+strings.Repeat("a", n))
			}
			padding := tc.maxBytes - len(padded(0))
			if atCap := padded(padding); len(atCap) != tc.maxBytes {
				t.Fatalf("built a %d-byte document, want %d", len(atCap), tc.maxBytes)
			} else if _, err := st.parse(atCap); err != nil {
				t.Fatalf("a document at the cap is refused: %v", err)
			}
			if _, err := st.parse(padded(padding + 1)); !errors.Is(err, jcs.ErrTooLarge) {
				t.Fatalf("a document over the cap: %v, want jcs.ErrTooLarge", err)
			}
		})
	}
}

// firstKeyWith returns a fresh copy of the first key of the operator identity raw, with field set to value.
func firstKeyWith(t *testing.T, raw []byte, field string, value any) map[string]any {
	t.Helper()
	var identity struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(raw, &identity); err != nil {
		t.Fatal(err)
	}
	identity.Keys[0][field] = value
	return identity.Keys[0]
}

func indented(t *testing.T, raw []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
