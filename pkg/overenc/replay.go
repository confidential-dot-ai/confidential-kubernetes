package overenc

import (
	"errors"
	"fmt"
)

// ReplayWindowSeconds is how far, in holder seconds, a request's timestamp may
// trail the newest accepted one.
const ReplayWindowSeconds = 120

var (
	// ErrRequestReplayed: the request ID was accepted before, or the timestamp
	// fell a whole window behind the newest accepted one.
	ErrRequestReplayed = errors.New("overenc: request replayed or outside the replay window")
	// ErrReplayWindowFull: accepting the request would exceed the window's
	// bound on remembered request IDs.
	ErrReplayWindowFull = errors.New("overenc: replay window full")
)

// ReplayWindow is one session's replay state over the holders' timestamps,
// never the server's clock. It keeps the newest accepted timestamp, high, and
// the IDs of accepted requests stamped after high - ReplayWindowSeconds:
//
//	accepted before and timestamp <= high - window   refuse, ErrRequestReplayed
//	ID remembered                                    refuse, ErrRequestReplayed
//	IDs left after raising high are at the bound     refuse, ErrReplayWindowFull
//	otherwise                                        accept, raise high, forget expired IDs
//
// A refusal changes nothing. Not safe for concurrent use: the caller makes
// Accept atomic with whatever else must hold at acceptance.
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

// Accept records request id stamped at timestamp, or refuses it.
func (w *ReplayWindow) Accept(id RequestID, timestamp uint64) error {
	if w.started && expired(timestamp, w.high) {
		return fmt.Errorf("%w: timestamp %d is a window behind %d", ErrRequestReplayed, timestamp, w.high)
	}
	if _, seen := w.ids[id]; seen {
		return fmt.Errorf("%w: request id seen", ErrRequestReplayed)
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
