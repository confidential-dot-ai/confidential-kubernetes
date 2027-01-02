package attestv2_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Bump: copy the file from attestation-spec test-vectors/ and update its digest.
const proofSchemasSHA256 = "4760ca50286cc5c68af8ebff6216ac6d1948a4e5f929ef93b4e0a2072090d067"

type vector struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected json.RawMessage `json:"expected"`
}

// loadVectors reads a pinned vector file in file order and fails on a repeated case name.
func loadVectors(t *testing.T, file, digest string) []vector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(raw); hex.EncodeToString(got[:]) != digest {
		t.Fatalf("%s does not match its pinned digest", file)
	}
	var doc struct {
		Cases []vector `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool, len(doc.Cases))
	for _, c := range doc.Cases {
		if seen[c.Name] {
			t.Fatalf("%s repeats case %q", file, c.Name)
		}
		seen[c.Name] = true
	}
	return doc.Cases
}

// vectorsOfSchema fails unless there are exactly wantCases cases, so a vector bump cannot drop one silently.
func vectorsOfSchema(t *testing.T, schema string, wantCases int) []vector {
	t.Helper()
	var cases []vector
	for _, c := range loadVectors(t, "proof-schemas.json", proofSchemasSHA256) {
		if c.Schema == schema {
			cases = append(cases, c)
		}
	}
	if len(cases) != wantCases {
		t.Fatalf("%s has %d cases, want %d", schema, len(cases), wantCases)
	}
	return cases
}

func proofSchemaInput(t *testing.T, name string) json.RawMessage {
	t.Helper()
	for _, c := range loadVectors(t, "proof-schemas.json", proofSchemasSHA256) {
		if c.Name == name {
			return c.Input
		}
	}
	t.Fatalf("proof-schemas.json has no case %q", name)
	return nil
}

func expectedBool(t *testing.T, c vector) bool {
	t.Helper()
	var want bool
	if err := json.Unmarshal(c.Expected, &want); err != nil {
		t.Fatal(err)
	}
	return want
}
