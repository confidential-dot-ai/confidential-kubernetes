package infra

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// Copied from github.com/confidential-dot-ai/attestation-spec 0c56475593261e5c5c97decb8aa2ac47d0c2f415; bump: re-copy test-vectors/<name>.json, then update its SHA-256 and case count.
const (
	liveStateSHA256         = "5d0e86c7c0172be75775966e0f5cace5c070d5d4a40cab12906b9d96c70dabda"
	liveStateInfraPollCases = 6
)

// readVectors decodes a spec vector file after checking its pinned digest.
func readVectors[C any](t *testing.T, name, digest string) []C {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != digest {
		t.Fatalf("%s: digest differs from the pin", name)
	}
	var file struct {
		Cases []C `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("%s: does not decode", name)
	}
	return file.Cases
}

func TestDecideLiveStateVectors(t *testing.T) {
	type poll struct {
		Check            string `json:"check"`
		AppliedRevision  uint64 `json:"applied_revision"`
		AppliedEntryHash string `json:"applied_entry_hash"`
		Revision         uint64 `json:"revision"`
		EntryHash        string `json:"entry_hash"`
		SettingsPresent  bool   `json:"settings_present"`
		LiveConfirmed    bool   `json:"live_confirmed"`
	}
	cases := readVectors[struct {
		Name     string          `json:"name"`
		Input    poll            `json:"input"`
		Expected json.RawMessage `json:"expected"`
	}](t, "live-state.json", liveStateSHA256)
	ran := 0
	for _, c := range cases {
		if c.Input.Check != "infra_poll" {
			continue
		}
		ran++
		applied := Applied{
			Revision:        c.Input.AppliedRevision,
			EntryHash:       parseHash(t, c.Input.AppliedEntryHash),
			SettingsPresent: c.Input.SettingsPresent,
		}
		polled := Polled{
			Revision:      c.Input.Revision,
			EntryHash:     parseHash(t, c.Input.EntryHash),
			LiveConfirmed: c.Input.LiveConfirmed,
		}
		if got, _ := json.Marshal(Decide(applied, polled)); string(got) != string(c.Expected) {
			t.Errorf("%s: decision is %s, want %s", c.Name, got, c.Expected)
		}
	}
	if ran != liveStateInfraPollCases {
		t.Fatalf("ran %d infra_poll cases, want %d", ran, liveStateInfraPollCases)
	}
}

func parseHash(t *testing.T, s string) cdschain.Hash {
	t.Helper()
	hash, err := cdschain.ParseHash(s)
	if err != nil {
		t.Fatal("entry hash is not 64 lowercase hex digits")
	}
	return hash
}

func TestDecide(t *testing.T) {
	hash := cdschain.Hash{1}
	tests := []struct {
		name    string
		applied Applied
		polled  Polled
		want    Decision
	}{
		{"first revision", Applied{}, Polled{Revision: 1, LiveConfirmed: true}, Apply},
		{"unconfirmed first revision", Applied{}, Polled{Revision: 1}, Reject},
		{"revision 0", Applied{}, Polled{LiveConfirmed: true}, Reject},
		{"lower revision, same entry", Applied{Revision: 3, EntryHash: hash}, Polled{Revision: 2, EntryHash: hash, LiveConfirmed: true}, Reject},
	}
	for _, tt := range tests {
		if got := Decide(tt.applied, tt.polled); got != tt.want {
			t.Errorf("%s: decision is %s, want %s", tt.name, got, tt.want)
		}
	}
}
