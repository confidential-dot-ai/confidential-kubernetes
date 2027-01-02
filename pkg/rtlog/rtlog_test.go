package rtlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

// Bump: copy test-vectors/boot-schemas.json from github.com/confidential-dot-ai/attestation-spec at a new commit, then update specCommit and specVectorsSHA256.
const specCommit = "0c56475593261e5c5c97decb8aa2ac47d0c2f415"

var specVectorsSHA256 = map[string]string{
	"boot-schemas.json": "3650f7021012c2e2245e2a232dd888971546b301b1f8cd03d96748cb59410259",
}

type schemaCase struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected bool            `json:"expected"`
}

// readSpecVectors decodes the pinned copy of a spec vector file.
func readSpecVectors(t *testing.T, name string, out any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != specVectorsSHA256[name] {
		t.Fatalf("testdata/%s is not the copy from spec commit %s", name, specCommit)
	}
	if err := strictjson.Unmarshal(data, out); err != nil {
		t.Fatalf("decode testdata/%s: %v", name, err)
	}
}

func TestSpecSchemaVectors(t *testing.T) {
	var vectors struct {
		Cases []schemaCase `json:"cases"`
	}
	readSpecVectors(t, "boot-schemas.json", &vectors)
	checked := 0
	for _, tc := range vectors.Cases {
		if tc.Schema != "rtlog.schema.json" {
			continue
		}
		checked++
		t.Run(tc.Name, func(t *testing.T) {
			if _, err := Parse(tc.Input); (err == nil) != tc.Expected {
				t.Fatalf("Parse accepted %t, want %t", err == nil, tc.Expected)
			}
		})
	}
	if checked == 0 {
		t.Fatal("no runtime log schema cases")
	}
}

func TestParseRefusesMalformedLogs(t *testing.T) {
	for name, events := range map[string]string{
		"no events":                  ``,
		"null events":                `,"events":null`,
		"no kind":                    `,"events":[{"value":"v"}]`,
		"no value":                   `,"events":[{"kind":"k"}]`,
		"null kind":                  `,"events":[{"kind":null,"value":"v"}]`,
		"number kind":                `,"events":[{"kind":1,"value":"v"}]`,
		"unknown event field":        `,"events":[{"kind":"k","value":"v","x":1}]`,
		"duplicate kind":             `,"events":[{"kind":"k","kind":"j","value":"v"}]`,
		"escaped duplicate kind":     `,"events":[{"kind":"k","ki\u006ed":"j","value":"v"}]`,
		"duplicate kind in new case": `,"events":[{"kind":"k","Kind":"j","value":"v"}]`,
		"Kelvin sign kind":           `,"events":[{"\u212aind":"k","value":"v"}]`,
		"lone surrogate":             `,"events":[{"kind":"k\udc00","value":"v"}]`,
		"invalid UTF-8":              `,"events":[{"kind":"k` + "\xff" + `","value":"v"}]`,
		"trailing data":              `,"events":[]} {`,
	} {
		if _, err := Parse([]byte(`{"schema":"confos-rtlog/v1"` + events + `}`)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte(`{"Schema":"confos-rtlog/v1","events":[]}`)); err == nil {
		t.Error("miscased schema: accepted")
	}
}

func TestParseSizeCap(t *testing.T) {
	raw, err := json.Marshal(map[string]any{"schema": schema, "events": wireEvents(workerEvents(256))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err != nil {
		t.Fatalf("largest worker log refused: %v", err)
	}
	atCap := append(raw, bytes.Repeat([]byte(" "), maxLogBytes-len(raw))...)
	if _, err := Parse(atCap); err != nil {
		t.Fatalf("log of exactly %d bytes refused: %v", maxLogBytes, err)
	}
	if _, err := Parse(append(atCap, ' ')); err == nil {
		t.Fatalf("log over %d bytes accepted", maxLogBytes)
	}
}

// workerEvents returns a profile-valid worker log with the given number of allowlist events.
func workerEvents(allowlist int) []Event {
	events := []Event{
		{Kind: "rootfs", Value: "sha256:" + strings.Repeat("1", 64)},
		{Kind: "trust-anchor", Value: "sha256:" + strings.Repeat("2", 64)},
	}
	for range allowlist {
		events = append(events, Event{Kind: "allowlist", Value: "sha256:" + strings.Repeat("3", 64)})
	}
	return events
}

func wireEvents(events []Event) []wireEvent {
	wire := make([]wireEvent, len(events))
	for i, e := range events {
		wire[i] = wireEvent{Kind: &e.Kind, Value: &e.Value}
	}
	return wire
}
