package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// Bump: copy test-vectors/proof-schemas.json of github.com/confidential-dot-ai/attestation-spec@0c56475593261e5c5c97decb8aa2ac47d0c2f415 to testdata/, then update this digest and releaseCaseNames.
const proofSchemasSHA256 = "4760ca50286cc5c68af8ebff6216ac6d1948a4e5f929ef93b4e0a2072090d067"

var releaseCaseNames = []string{"release-invalid-version", "release-missing-ta-boot-ref", "release-per-role"}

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

// releaseVectors returns the pinned release-manifest cases by name, with canonical inputs.
func releaseVectors(t *testing.T) map[string]schemaCase {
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
	releases := map[string]schemaCase{}
	for _, tc := range vectors.Cases {
		if tc.Schema == "release-manifest.schema.json" {
			if tc.Input, err = jcs.Canonicalize(tc.Input); err != nil {
				t.Fatal(err)
			}
			releases[tc.Name] = tc
		}
	}
	if names := slices.Sorted(maps.Keys(releases)); !slices.Equal(names, releaseCaseNames) {
		t.Fatalf("release-manifest cases are %q, want %q", names, releaseCaseNames)
	}
	return releases
}

func TestSpecSchemaVectors(t *testing.T) {
	for name, tc := range releaseVectors(t) {
		t.Run(name, func(t *testing.T) {
			m, err := ParseReleaseManifest(tc.Input)
			if (err == nil) != tc.Expected {
				t.Fatalf("accepted = %t, want %t (%v)", err == nil, tc.Expected, err)
			}
			if encoded, _ := jcs.Marshal(m); err == nil && !bytes.Equal(encoded, tc.Input) {
				t.Fatal("the parsed manifest does not encode to its input")
			}
		})
	}
}

type documentEdit struct {
	path   string
	value  string
	accept bool
}

var documentEdits = map[string]documentEdit{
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
	valid := releaseVectors(t)["release-per-role"].Input
	for name, tc := range documentEdits {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseReleaseManifest(edited(t, valid, tc.path, tc.value)); (err == nil) != tc.accept {
				t.Fatalf("accepted = %t, want %t (%v)", err == nil, tc.accept, err)
			}
		})
	}
}

func TestNullMembersRefused(t *testing.T) {
	valid := releaseVectors(t)["release-per-role"].Input
	objects := []string{"source", "boot_refs", "boot_refs.ta", "boot_refs.worker", "rootfs", "rootfs.ta", "rootfs.worker", "component_set"}
	for _, path := range objects {
		if _, err := ParseReleaseManifest(edited(t, valid, path, nil)); err == nil {
			t.Errorf("null %s accepted", path)
		}
	}
}

func TestSizeCap(t *testing.T) {
	valid := releaseVectors(t)["release-per-role"].Input
	withURLPadding := func(n int) []byte {
		return edited(t, valid, "component_set.url", "https://releases.example/"+strings.Repeat("a", n))
	}
	padding := maxReleaseManifestBytes - len(withURLPadding(0))
	if atCap := withURLPadding(padding); len(atCap) != maxReleaseManifestBytes {
		t.Fatalf("built a %d-byte manifest, want %d", len(atCap), maxReleaseManifestBytes)
	} else if _, err := ParseReleaseManifest(atCap); err != nil {
		t.Fatalf("a manifest at the cap is refused: %v", err)
	}
	if _, err := ParseReleaseManifest(withURLPadding(padding + 1)); !errors.Is(err, jcs.ErrTooLarge) {
		t.Fatalf("a manifest over the cap: %v, want jcs.ErrTooLarge", err)
	}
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
