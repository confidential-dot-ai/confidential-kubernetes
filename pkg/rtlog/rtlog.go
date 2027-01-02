// Package rtlog parses the confos-rtlog/v1 runtime measurement log, checks it
// against a node role and finds the events a register value proves.
package rtlog

import (
	"crypto/sha512"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	sigsjson "sigs.k8s.io/json"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

const schema = "confos-rtlog/v1"

// maxLogBytes bounds Parse input; a worker log at its event cap is about 27 KiB.
const maxLogBytes = 64 << 10

const digestDomain = "confos-rtlog/v1"

// fieldSeparator ends the domain and the kind in an event's digest payload.
const fieldSeparator = "\x00"

const (
	kindRootfs      = "rootfs"
	kindTrustAnchor = "trust-anchor"
	kindAllowlist   = "allowlist"
	// headEvents counts the rootfs and trust-anchor events that start every log.
	headEvents         = 2
	maxAllowlistEvents = 256
)

// Register is a SHA-384 extend register: TDX RTMR[3] or SNP KMR[0].
type Register [sha512.Size384]byte

// Role selects the event profile a node's log must follow.
type Role string

const (
	TrustAuthority Role = "ta"
	Worker         Role = "worker"
)

// Event is one measured entry: its digest is extended into the register.
type Event struct {
	Kind  string
	Value string
}

// Log is a parsed runtime log. Callers see only copies of its events.
type Log struct {
	events []Event
}

// Candidate is a register value the log proves and the events that produce it.
type Candidate struct {
	Register Register
	Events   []Event
}

type wireLog struct {
	Schema string      `json:"schema"`
	Events []wireEvent `json:"events"`
}

type wireEvent struct {
	Kind  *string `json:"kind"`
	Value *string `json:"value"`
}

var taggedSHA256 = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var errSeparator = errors.New("kind or value holds the NUL field separator")

// Parse decodes a log strictly: oversized input, unknown, miscased, duplicate
// or missing fields, another schema and a NUL in a kind or value are refused.
func Parse(raw []byte) (Log, error) {
	if len(raw) > maxLogBytes {
		return Log{}, fmt.Errorf("runtime log exceeds %d bytes", maxLogBytes)
	}
	var wire wireLog
	if err := decodeStrict(raw, &wire); err != nil {
		return Log{}, fmt.Errorf("decode runtime log: %w", err)
	}
	if wire.Schema != schema {
		return Log{}, errors.New("runtime log schema is not " + schema)
	}
	if wire.Events == nil {
		return Log{}, errors.New("runtime log events are missing or null")
	}
	events, err := decodeEvents(wire.Events)
	if err != nil {
		return Log{}, err
	}
	return Log{
		events: events,
	}, nil
}

func decodeStrict(raw []byte, wire *wireLog) error {
	if err := strictjson.Validate(raw); err != nil {
		return err
	}
	return unmarshalCaseExact(raw, wire)
}

func unmarshalCaseExact(raw []byte, wire *wireLog) error {
	strictErrors, err := sigsjson.UnmarshalStrict(raw, wire)
	if err != nil {
		return err
	}
	if len(strictErrors) != 0 {
		return errors.New("unknown or miscased field")
	}
	return nil
}

func decodeEvents(wire []wireEvent) ([]Event, error) {
	events := make([]Event, len(wire))
	for i, w := range wire {
		event, err := w.event()
		if err != nil {
			return nil, fmt.Errorf("runtime log event %d: %w", i, err)
		}
		events[i] = event
	}
	return events, nil
}

func (w wireEvent) event() (Event, error) {
	if w.Kind == nil || w.Value == nil {
		return Event{}, errors.New("kind and value are required")
	}
	event := Event{
		Kind:  *w.Kind,
		Value: *w.Value,
	}
	if holdsSeparator(event) {
		return Event{}, errSeparator
	}
	return event, nil
}

func holdsSeparator(e Event) bool {
	return strings.Contains(e.Kind, fieldSeparator) || strings.Contains(e.Value, fieldSeparator)
}

// Match checks the log against role and returns the events that produce register.
func Match(log Log, role Role, register Register) ([]Event, error) {
	candidates, err := Candidates(log, role)
	if err != nil {
		return nil, err
	}
	for _, c := range candidates {
		if c.Register == register {
			return c.Events, nil
		}
	}
	return nil, errors.New("runtime log does not replay to the register")
}

// Candidates checks the log against role, then replays the whole log and,
// when its last event is allowlist, the log without that event.
func Candidates(log Log, role Role) ([]Candidate, error) {
	if err := checkProfile(log.events, role); err != nil {
		return nil, err
	}
	var candidates []Candidate
	for _, events := range provableEventLists(log.events) {
		register, err := replay(events)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, Candidate{
			Register: register,
			Events:   slices.Clone(events),
		})
	}
	return candidates, nil
}

// provableEventLists allows one allowlist event that the node journals before it extends it.
func provableEventLists(events []Event) [][]Event {
	lists := [][]Event{events}
	last := len(events) - 1
	if events[last].Kind == kindAllowlist {
		lists = append(lists, events[:last])
	}
	return lists
}

// checkProfile checks every event, including one not yet extended, against role.
func checkProfile(events []Event, role Role) error {
	limit, err := maxEvents(role)
	if err != nil {
		return err
	}
	if len(events) < headEvents || len(events) > limit {
		return fmt.Errorf("runtime log has %d events, want %d to %d", len(events), headEvents, limit)
	}
	for i, e := range events {
		if e.Kind != profileKind(i) {
			return fmt.Errorf("runtime log event %d is not a %s event", i, profileKind(i))
		}
		if !taggedSHA256.MatchString(e.Value) {
			return fmt.Errorf("runtime log event %d value is not a tagged SHA-256", i)
		}
	}
	return nil
}

func maxEvents(role Role) (int, error) {
	switch role {
	case TrustAuthority:
		return headEvents, nil
	case Worker:
		return headEvents + maxAllowlistEvents, nil
	default:
		return 0, errors.New("unknown runtime log role")
	}
}

func profileKind(index int) string {
	switch index {
	case 0:
		return kindRootfs
	case 1:
		return kindTrustAnchor
	default:
		return kindAllowlist
	}
}

// replay extends each event digest, in order, into a register that starts at zero.
func replay(events []Event) (Register, error) {
	var register Register
	for i, e := range events {
		if holdsSeparator(e) {
			return Register{}, fmt.Errorf("runtime log event %d: %w", i, errSeparator)
		}
		digest := sha512.Sum384(eventPayload(e))
		register = sha512.Sum384(slices.Concat(register[:], digest[:]))
	}
	return register, nil
}

func eventPayload(e Event) []byte {
	return []byte(digestDomain + fieldSeparator + e.Kind + fieldSeparator + e.Value)
}
