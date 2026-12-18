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
	// ErrRequestExpired: the timestamp trails the newest accepted one, or for
	// a router key the service clock, by the whole window.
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
//	router key and timestamp <= now - window        refuse, ErrRequestExpired
//	timestamp > now + MaxClockAheadSeconds          refuse, ErrClockSkew
//	IDs left after raising high are at the bound    refuse, ErrReplayWindowFull
//	otherwise                                       accept, raise high, forget expired IDs
//
// The service clock, now, is used for the third and fourth rules only; the
// third applies to a router key's window ([NewKeyReplayWindow]) alone. A
// refusal changes nothing. Not safe for concurrent use: the caller makes
// Accept atomic with whatever else must hold at acceptance.
type ReplayWindow struct {
	maxIDs int
	// clockFloor refuses timestamps the whole window behind the service
	// clock: no session lifetime bounds how late a key request arrives.
	clockFloor bool
	started    bool
	high       uint64
	ids        map[RequestID]struct{}
	peak       int                    // largest len(ids) since ids was allocated
	bySecond   map[uint64][]RequestID // at most ReplayWindowSeconds keys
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

// NewKeyReplayWindow is [NewReplayWindow] for a router key's requests, which
// it also refuses ReplayWindowSeconds or more behind the service clock.
func NewKeyReplayWindow(maxIDs int) *ReplayWindow {
	w := NewReplayWindow(maxIDs)
	w.clockFloor = true
	return w
}

// Check returns the refusal Accept would give request id stamped at
// timestamp under service clock now, or nil, and records nothing.
func (w *ReplayWindow) Check(id RequestID, timestamp, now uint64) error {
	if _, seen := w.ids[id]; seen {
		return ErrRequestReplayed
	}
	if w.started && expired(timestamp, w.high) {
		return fmt.Errorf("%w: timestamp %d, newest %d", ErrRequestExpired, timestamp, w.high)
	}
	if w.clockFloor && expired(timestamp, now) {
		return fmt.Errorf("%w: timestamp %d, service clock %d", ErrRequestExpired, timestamp, now)
	}
	if timestamp > now && timestamp-now > MaxClockAheadSeconds {
		return fmt.Errorf("%w: timestamp %d, service clock %d", ErrClockSkew, timestamp, now)
	}
	if len(w.ids)-w.expiring(w.raisedHigh(timestamp)) >= w.maxIDs {
		return ErrReplayWindowFull
	}
	return nil
}

// Accept records request id stamped at timestamp, or refuses it. now is the
// service clock in Unix seconds.
func (w *ReplayWindow) Accept(id RequestID, timestamp, now uint64) error {
	if err := w.Check(id, timestamp, now); err != nil {
		return err
	}
	high := w.raisedHigh(timestamp)
	w.forget(high)
	w.started, w.high = true, high
	w.ids[id] = struct{}{}
	w.peak = max(w.peak, len(w.ids))
	w.bySecond[timestamp] = append(w.bySecond[timestamp], id)
	return nil
}

// forget drops the IDs high leaves behind the window. Deleting from a map
// keeps its table, so once fewer than half its peak remain it copies them into
// a new map: the memory held then tracks Len, which callers budget.
func (w *ReplayWindow) forget(high uint64) {
	for second, ids := range w.bySecond {
		if expired(second, high) {
			for _, old := range ids {
				delete(w.ids, old)
			}
			delete(w.bySecond, second)
		}
	}
	if len(w.ids) >= w.peak/2 {
		return
	}
	ids := make(map[RequestID]struct{}, len(w.ids))
	for id := range w.ids {
		ids[id] = struct{}{}
	}
	w.ids, w.peak = ids, len(ids)
}

// Len returns how many request IDs the window remembers.
func (w *ReplayWindow) Len() int { return len(w.ids) }

// Growth returns how many more request IDs the window would remember after
// accepting a request stamped at timestamp: one, less those it would forget.
func (w *ReplayWindow) Growth(timestamp uint64) int {
	return 1 - w.expiring(w.raisedHigh(timestamp))
}

// raisedHigh is high after accepting a request stamped at timestamp.
func (w *ReplayWindow) raisedHigh(timestamp uint64) uint64 {
	if !w.started {
		return timestamp
	}
	return max(w.high, timestamp)
}

// expiring counts the remembered IDs that high leaves behind the window.
func (w *ReplayWindow) expiring(high uint64) int {
	n := 0
	for second, ids := range w.bySecond {
		if expired(second, high) {
			n += len(ids)
		}
	}
	return n
}

// expired reports timestamp <= high - ReplayWindowSeconds without wrapping.
func expired(timestamp, high uint64) bool {
	return high >= ReplayWindowSeconds && timestamp <= high-ReplayWindowSeconds
}
