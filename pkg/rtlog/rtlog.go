// Package rtlog reads the confos-rtlog/v1 runtime measurement log that a node
// extends into its measurement register.
package rtlog

import (
	"errors"
	"fmt"
	"strings"

	sigsjson "sigs.k8s.io/json"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

const schema = "confos-rtlog/v1"

// maxLogBytes bounds Parse input; a worker log at its event cap is about 27 KiB.
const maxLogBytes = 64 << 10

// fieldSeparator ends the domain and the kind in an event's digest payload.
const fieldSeparator = "\x00"

// Event is one measured entry: its digest is extended into the register.
type Event struct {
	Kind  string
	Value string
}

// Log is a parsed runtime log.
type Log struct {
	events []Event
}

type wireLog struct {
	Schema string      `json:"schema"`
	Events []wireEvent `json:"events"`
}

type wireEvent struct {
	Kind  *string `json:"kind"`
	Value *string `json:"value"`
}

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
