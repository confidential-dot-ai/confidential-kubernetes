package allowlist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// acceptedAllowlistCases counts the allowlistSchemaCases of chains-schemas.json that are accepted.
const acceptedAllowlistCases = 3

func TestCanonicalV2SchemaVectors(t *testing.T) {
	accepted, refused := allowlistSchemaVectors(t)
	if len(accepted) != acceptedAllowlistCases || len(accepted)+len(refused) != allowlistSchemaCases {
		t.Fatalf("%d accepted and %d refused allowlist cases, want %d of %d accepted", len(accepted), len(refused), acceptedAllowlistCases, allowlistSchemaCases)
	}
	for _, tc := range accepted {
		if got, err := CanonicalV2(tc.Input); err != nil || !bytes.Equal(got, mustCanonicalize(t, tc.Input)) {
			t.Errorf("%s: CanonicalV2 did not return the canonical bytes", tc.Name)
		}
	}
	for _, tc := range refused {
		if got, err := CanonicalV2(tc.Input); err == nil || got != nil {
			t.Errorf("%s: CanonicalV2 accepted a refused document", tc.Name)
		}
	}
}

func TestCanonicalV2UndoesOrderWhiteSpaceAndEscapes(t *testing.T) {
	accepted, _ := allowlistSchemaVectors(t)
	for _, tc := range accepted {
		canonical := mustCanonicalize(t, tc.Input)
		var value any
		if err := json.Unmarshal(canonical, &value); err != nil {
			t.Fatal("decode the document")
		}
		input := []byte(respelled(value))
		got, err := CanonicalV2(input)
		if bytes.Equal(input, canonical) || err != nil || !bytes.Equal(got, canonical) || mustParseV2(t, got).Digest != DigestV2(canonical) {
			t.Errorf("%s: CanonicalV2 of the respelled document is not the canonical document", tc.Name)
		}
	}
}

func TestCanonicalV2SizeCap(t *testing.T) {
	doc := testV2Doc(t, oneTestSet(), digestOnlyWorkload())
	overCap := append(bytes.Repeat([]byte(" "), MaxV2Bytes+1-len(doc)), doc...)
	if _, err := CanonicalV2(overCap); !errors.Is(err, jcs.ErrTooLarge) {
		t.Fatal("CanonicalV2 did not refuse a document one byte over the cap by its size")
	}
	if got, err := CanonicalV2(overCap[1:]); err != nil || !bytes.Equal(got, doc) {
		t.Fatal("CanonicalV2 refused a document at the cap")
	}
}

func TestCanonicalV2KeepsAnExplicitDeny(t *testing.T) {
	explicit := containerDoc(t, "mounts", map[string]any{
		"policy": "deny",
	})
	omitted := testV2Doc(t, oneTestSet(), digestOnlyWorkload())
	if got, err := CanonicalV2(explicit); err != nil || !bytes.Equal(got, explicit) || bytes.Equal(got, omitted) {
		t.Fatal("CanonicalV2 dropped an explicit deny")
	}
	if !bytes.Equal(mustJCS(t, mustParseV2(t, explicit).Allowlist), mustJCS(t, mustParseV2(t, omitted).Allowlist)) {
		t.Fatal("an explicit deny and its omission parse to different models")
	}
}

// allowlistSchemaVectors splits the allowlist cases of chains-schemas.json by their verdict.
func allowlistSchemaVectors(t *testing.T) (accepted, refused []specCase) {
	t.Helper()
	for _, tc := range readSpecCases(t, "chains-schemas.json", chainsSchemasSHA256) {
		switch {
		case tc.Schema != "allowlist.schema.json":
		case tc.wantAccepted(t):
			accepted = append(accepted, tc)
		default:
			refused = append(refused, tc)
		}
	}
	return accepted, refused
}

func mustCanonicalize(t *testing.T, raw []byte) []byte {
	t.Helper()
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatal("canonicalize the document")
	}
	return canonical
}

// respelled writes value with each object's members in reverse order, white space added and every string character escaped.
func respelled(value any) string {
	var parts []string
	switch v := value.(type) {
	case map[string]any:
		for _, key := range slices.Backward(slices.Sorted(maps.Keys(v))) {
			parts = append(parts, escaped(key)+" : "+respelled(v[key]))
		}
		return "{\n" + strings.Join(parts, ",\n") + "\n}"
	case []any:
		for _, element := range v {
			parts = append(parts, respelled(element))
		}
		return "[ " + strings.Join(parts, " , ") + " ]"
	case string:
		return escaped(v)
	}
	raw, _ := json.Marshal(value)
	return string(raw)
}

func escaped(s string) string {
	var out strings.Builder
	for _, unit := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&out, `\u%04X`, unit)
	}
	return `"` + out.String() + `"`
}
