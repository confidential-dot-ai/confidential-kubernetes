package rtlog

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

// Bump: copy test-vectors/{rtlog,boot-schemas,kmr}.json from github.com/confidential-dot-ai/attestation-spec at a new commit, then update specCommit and specVectorsSHA256.
const specCommit = "0c56475593261e5c5c97decb8aa2ac47d0c2f415"

var specVectorsSHA256 = map[string]string{
	"rtlog.json":        "3d8ba83f78bdb5acc173cdbbb1fc1de8782e327630ef914aaa0625268b29021b",
	"boot-schemas.json": "3650f7021012c2e2245e2a232dd888971546b301b1f8cd03d96748cb59410259",
	"kmr.json":          "855ec70fce0ab2fa3d99d6a08cac71f0690948e2c908743fa35ce87e5c359c0b",
}

type runtimeLogCase struct {
	Name  string `json:"name"`
	Input struct {
		Register        string          `json:"register"`
		Role            *Role           `json:"role"`
		RuntimeLog      json.RawMessage `json:"rtlog"`
		RepeatAllowlist *struct {
			Count  int      `json:"count"`
			Values []string `json:"values"`
		} `json:"repeat_allowlist"`
	} `json:"input"`
	Expected struct {
		AcceptedEvents int    `json:"accepted_events"`
		Refusal        string `json:"error"`
		Steps          []struct {
			PayloadB64 string `json:"payload_b64"`
			Digest     string `json:"digest"`
			Register   string `json:"register"`
		} `json:"steps"`
	} `json:"expected"`
}

type schemaCase struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected bool            `json:"expected"`
}

type kmrCase struct {
	Name  string `json:"name"`
	Input struct {
		Boot       bool            `json:"boot"`
		EventLog   string          `json:"event_log"`
		ReportData string          `json:"report_data"`
		Role       Role            `json:"role"`
		RuntimeLog json.RawMessage `json:"rtlog"`
		Transcript string          `json:"transcript"`
	} `json:"input"`
	Expected struct {
		Accepted     bool     `json:"accepted"`
		EventCount   int      `json:"event_count"`
		KMR0         string   `json:"kmr0"`
		PreimageB64  string   `json:"preimage_b64"`
		WarningCodes []string `json:"warning_codes"`
	} `json:"expected"`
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

func TestSpecRuntimeLogVectors(t *testing.T) {
	var vectors struct {
		Cases []runtimeLogCase `json:"cases"`
	}
	readSpecVectors(t, "rtlog.json", &vectors)
	for _, tc := range vectors.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			log, proven, err := parseAndProve(t, tc)
			wantRefused := tc.Expected.Refusal != ""
			if wantRefused || err != nil {
				if wantRefused != (err != nil) {
					t.Fatalf("refused %t, want %t", err != nil, wantRefused)
				}
				return
			}
			if !slices.Equal(proven, log.events[:tc.Expected.AcceptedEvents]) {
				t.Fatalf("proved %d events, want the first %d", len(proven), tc.Expected.AcceptedEvents)
			}
			checkSteps(t, tc, log.events)
		})
	}
}

// parseAndProve matches a log with a role; a log without one only replays in full.
func parseAndProve(t *testing.T, tc runtimeLogCase) (Log, []Event, error) {
	t.Helper()
	log, err := Parse(tc.Input.RuntimeLog)
	if err != nil {
		return Log{}, nil, err
	}
	appendRepeatedAllowlist(&log, tc)
	register := decodeRegister(t, tc.Input.Register)
	if tc.Input.Role != nil {
		proven, err := Match(log, *tc.Input.Role, register)
		return log, proven, err
	}
	if full, err := replay(log.events); err != nil || full != register {
		return Log{}, nil, errors.New("generic replay refused")
	}
	return log, log.events, nil
}

// appendRepeatedAllowlist appends repeat_allowlist.count events, taking values in turn.
func appendRepeatedAllowlist(log *Log, tc runtimeLogCase) {
	repeat := tc.Input.RepeatAllowlist
	if repeat == nil {
		return
	}
	for i := range repeat.Count {
		log.events = append(log.events, Event{
			Kind:  kindAllowlist,
			Value: repeat.Values[i%len(repeat.Values)],
		})
	}
}

func decodeRegister(t *testing.T, s string) Register {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha512.Size384 {
		t.Fatal("register is not 96 hex characters")
	}
	return Register(b)
}

func checkSteps(t *testing.T, tc runtimeLogCase, events []Event) {
	t.Helper()
	if len(tc.Expected.Steps) > len(events) {
		t.Fatalf("%d steps for %d events", len(tc.Expected.Steps), len(events))
	}
	for i, step := range tc.Expected.Steps {
		payload := eventPayload(events[i])
		digest := sha512.Sum384(payload)
		register, err := replay(events[:i+1])
		if err != nil {
			t.Fatal(err)
		}
		if base64.StdEncoding.EncodeToString(payload) != step.PayloadB64 {
			t.Errorf("step %d: digest payload differs", i)
		}
		if hex.EncodeToString(digest[:]) != step.Digest {
			t.Errorf("step %d: event digest differs", i)
		}
		if hex.EncodeToString(register[:]) != step.Register {
			t.Errorf("step %d: register differs", i)
		}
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

func TestSpecKMRReplay(t *testing.T) {
	var vectors struct {
		Cases []kmrCase `json:"cases"`
	}
	readSpecVectors(t, "kmr.json", &vectors)
	for _, tc := range vectors.Cases {
		if !tc.Expected.Accepted {
			continue
		}
		t.Run(tc.Name, func(t *testing.T) {
			log, err := Parse(tc.Input.RuntimeLog)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			proven, err := Match(log, tc.Input.Role, decodeRegister(t, tc.Expected.KMR0))
			if err != nil || len(proven) != tc.Expected.EventCount {
				t.Fatalf("proved %d events, want %d: %v", len(proven), tc.Expected.EventCount, err)
			}
		})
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
	raw, err := json.Marshal(map[string]any{"schema": schema, "events": wireEvents(workerEvents(maxAllowlistEvents))})
	if err != nil {
		t.Fatal(err)
	}
	log, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Candidates(log, Worker); err != nil {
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

func TestReplayRefusesNUL(t *testing.T) {
	for _, events := range [][]Event{
		{{Kind: "a\x00b", Value: "c"}},
		{{Kind: "a", Value: "b\x00c"}},
		append(workerEvents(1), Event{Kind: kindAllowlist, Value: "\x00"}),
	} {
		if _, err := replay(events); err == nil {
			t.Errorf("replayed an event holding NUL")
		}
	}
	if _, err := replay(workerEvents(1)); err != nil {
		t.Fatal(err)
	}
}

func TestCheckProfileRefusesMalformedValues(t *testing.T) {
	hex64 := strings.Repeat("a", 64)
	for _, value := range []string{
		"sha256:" + strings.ToUpper(hex64), "SHA256:" + hex64, "sha384:" + hex64,
		"sha256:" + hex64[1:], "sha256:" + hex64 + "a", hex64, "sha256:" + hex64 + "\n", "x" + "sha256:" + hex64,
	} {
		for i := range 3 {
			events := workerEvents(1)
			events[i].Value = value
			if checkProfile(events, Worker) == nil {
				t.Errorf("value %d of %q accepted", i, value)
			}
		}
	}
}

func TestCheckProfileRefusesMisplacedKinds(t *testing.T) {
	for _, kind := range []string{kindRootfs, kindTrustAnchor, "Allowlist"} {
		events := workerEvents(1)
		events[2].Kind = kind
		if checkProfile(events, Worker) == nil {
			t.Errorf("%s accepted after the trust-anchor event", kind)
		}
	}
	for _, role := range []Role{TrustAuthority, Worker} {
		if checkProfile(workerEvents(0)[:1], role) == nil {
			t.Errorf("%s accepted a log without a trust-anchor event", role)
		}
	}
}

func TestMatchChecksProfile(t *testing.T) {
	allowlistOnly := Log{events: workerEvents(1)[2:]}
	if _, err := Match(allowlistOnly, Worker, Register{}); err == nil {
		t.Error("matched an allowlist-only log")
	}
	log := Log{events: workerEvents(0)}
	register, err := replay(log.events)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []Role{"", "TA", "Worker"} {
		if _, err := Match(log, role, register); err == nil {
			t.Errorf("role %q accepted", role)
		}
	}
}

func TestMatchReturnsACopy(t *testing.T) {
	log := Log{events: workerEvents(1)}
	for _, proven := range [][]Event{log.events, log.events[:2]} {
		register, err := replay(proven)
		if err != nil {
			t.Fatal(err)
		}
		matched, err := Match(log, Worker, register)
		if err != nil || len(matched) != len(proven) {
			t.Fatalf("matched %d events, want %d: %v", len(matched), len(proven), err)
		}
		matched[0].Value = "changed"
		if log.events[0].Value == "changed" {
			t.Fatal("changing a matched event changed the log")
		}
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
