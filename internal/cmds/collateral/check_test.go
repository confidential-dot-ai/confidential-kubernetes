package collateral

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCheckAcceptsACandidateForTheEnrolledQuote runs the offline check on
// Intel-signed responses recorded for the fixture quote, at their recorded time.
func TestCheckAcceptsACandidateForTheEnrolledQuote(t *testing.T) {
	const fixture = "../../localverify/testdata/uptodate"
	at := time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC)
	data, err := os.ReadFile(filepath.Join(fixture, "pcs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recorded map[string]struct {
		Body   []byte      `json:"body"`
		Header http.Header `json:"header"`
	}
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}
	var responses intelResponses
	for name, response := range recorded {
		err := responses.record(intelResponse{
			Name:   name,
			Header: response.Header,
			Body:   response.Body,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	quote := filepath.Join(fixture, "quote.bin")
	end, err := responses.deadline(t.Context(), quote, &responses, at)
	if err != nil {
		t.Fatal(err)
	}
	if !end.After(at) {
		t.Fatalf("deadline %s is not after the verification time %s", end, at)
	}
	out := filepath.Join(t.TempDir(), "candidate")
	manifest := responses.manifest("inventory", 1, end)
	if err := responses.write(out, manifest); err != nil {
		t.Fatal(err)
	}
	objects := filepath.Join(out, "objects")

	var printed bytes.Buffer
	if err := check(t.Context(), quote, &manifest, objects, at, &printed); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(printed.String()); got != end.Format(time.RFC3339Nano) {
		t.Fatalf("printed expiry %q, want %s", got, end.Format(time.RFC3339Nano))
	}

	late := manifest
	late.ExpiresAt = end.Add(time.Second)
	if err := check(t.Context(), quote, &late, objects, at, &printed); err == nil || !strings.Contains(err.Error(), "outside Intel validity") {
		t.Fatalf("an expiry past the Intel deadline: %v", err)
	}
	if err := check(t.Context(), quote, &manifest, objects, end, &printed); err == nil {
		t.Fatal("accepted a candidate at its expiry instant")
	}
}
