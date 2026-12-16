package overenc

import (
	"errors"
	"fmt"
)

const (
	// ReplayWindowSeconds is how far, in holder seconds, a request's timestamp
	// may trail the newest accepted one.
	ReplayWindowSeconds = 120
	// MaxClockAheadSeconds is how far a request's timestamp may lead the
	// service clock.
	MaxClockAheadSeconds = 60
)

var (
	// ErrRequestReplayed: the request ID was accepted before.
	ErrRequestReplayed = errors.New("overenc: request replayed")
	// ErrRequestExpired: the timestamp trails the newest accepted one by the
	// whole window.
	ErrRequestExpired = errors.New("overenc: request timestamp behind the replay window")
	// ErrClockSkew: the timestamp leads the service clock by more than
	// MaxClockAheadSeconds.
	ErrClockSkew = errors.New("overenc: request timestamp ahead of the service clock")
	// ErrReplayWindowFull: accepting the request would exceed the window's
	// bound on remembered request IDs.
	ErrReplayWindowFull = errors.New("overenc: replay window full")
)

// ReplayWindow is one session's replay state. It keeps the newest accepted
// timestamp, high, and the IDs of accepted requests stamped after
// high - ReplayWindowSeconds. The first rule that applies decides:
//
//	ID remembered                                   refuse, ErrRequestReplayed
//	accepted before and timestamp <= high - window  refuse, ErrRequestExpired
//	timestamp > now + MaxClockAheadSeconds          refuse, ErrClockSkew
//	IDs left after raising high are at the bound    refuse, ErrReplayWindowFull
//	otherwise                                       accept, raise high, forget expired IDs
//
// The service clock, now, is used for the third rule only. A refusal changes
// nothing. Not safe for concurrent use: the caller makes Accept atomic with
// whatever else must hold at acceptance.
type ReplayWindow struct {
	maxIDs   int
	started  bool
	high     uint64
	ids      map[RequestID]struct{}
	bySecond map[uint64][]RequestID // at most ReplayWindowSeconds keys
}

// NewReplayWindow returns an empty window that remembers at most maxIDs
// request IDs. It panics if maxIDs < 1, a bound that refuses every request.
func NewReplayWindow(maxIDs int) *ReplayWindow {
	if maxIDs < 1 {
		panic(fmt.Sprintf("overenc: replay window bound %d, want at least 1", maxIDs))
	}
	return &ReplayWindow{
		maxIDs:   maxIDs,
		ids:      make(map[RequestID]struct{}),
		bySecond: make(map[uint64][]RequestID),
	}
}

// Accept records request id stamped at timestamp, or refuses it. now is the
// service clock in Unix seconds.
func (w *ReplayWindow) Accept(id RequestID, timestamp, now uint64) error {
	if _, seen := w.ids[id]; seen {
		return ErrRequestReplayed
	}
	if w.started && expired(timestamp, w.high) {
		return fmt.Errorf("%w: timestamp %d, newest %d", ErrRequestExpired, timestamp, w.high)
	}
	if timestamp > now && timestamp-now > MaxClockAheadSeconds {
		return fmt.Errorf("%w: timestamp %d, service clock %d", ErrClockSkew, timestamp, now)
	}
	high := timestamp
	if w.started {
		high = max(w.high, timestamp)
	}
	remaining := len(w.ids)
	for second, ids := range w.bySecond {
		if expired(second, high) {
			remaining -= len(ids)
		}
	}
	if remaining >= w.maxIDs {
		return ErrReplayWindowFull
	}
	for second, ids := range w.bySecond {
		if expired(second, high) {
			for _, old := range ids {
				delete(w.ids, old)
			}
			delete(w.bySecond, second)
		}
	}
	w.started, w.high = true, high
	w.ids[id] = struct{}{}
	w.bySecond[timestamp] = append(w.bySecond[timestamp], id)
	return nil
}

// expired reports timestamp <= high - ReplayWindowSeconds without wrapping.
func expired(timestamp, high uint64) bool {
	return high >= ReplayWindowSeconds && timestamp <= high-ReplayWindowSeconds
}
