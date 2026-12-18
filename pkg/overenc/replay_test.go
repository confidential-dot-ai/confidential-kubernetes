package overenc

import (
	"errors"
	"math"
	"reflect"
	"testing"
)

func TestReplayWindowAccept(t *testing.T) {
	type step struct {
		id        byte
		timestamp uint64
		now       uint64
		want      error
	}
	const late = math.MaxUint64 // a service clock no timestamp leads
	tests := []struct {
		name           string
		maxIDs         int
		steps          []step
		wantRemembered int
	}{
		{
			name:           "first request",
			maxIDs:         8,
			steps:          []step{{1, 100, late, nil}},
			wantRemembered: 1,
		},
		{
			name:           "equal timestamp",
			maxIDs:         8,
			steps:          []step{{1, 100, late, nil}, {2, 100, late, nil}},
			wantRemembered: 2,
		},
		{
			name:           "older within window",
			maxIDs:         8,
			steps:          []step{{1, 200, late, nil}, {2, 81, late, nil}},
			wantRemembered: 2,
		},
		{
			name:           "exactly at window edge",
			maxIDs:         8,
			steps:          []step{{1, 200, late, nil}, {2, 80, late, ErrRequestExpired}},
			wantRemembered: 1,
		},
		{
			name:           "replayed id",
			maxIDs:         8,
			steps:          []step{{1, 100, late, nil}, {1, 100, late, ErrRequestReplayed}},
			wantRemembered: 1,
		},
		{
			name:           "replay after eviction",
			maxIDs:         8,
			steps:          []step{{1, 100, late, nil}, {2, 220, late, nil}, {1, 100, late, ErrRequestExpired}},
			wantRemembered: 1,
		},
		{
			name:           "high raise evicts",
			maxIDs:         8,
			steps:          []step{{1, 100, late, nil}, {2, 150, late, nil}, {3, 250, late, nil}},
			wantRemembered: 2,
		},
		{
			name:           "set at the bound with the same timestamp",
			maxIDs:         2,
			steps:          []step{{1, 100, late, nil}, {2, 100, late, nil}, {3, 100, late, ErrReplayWindowFull}},
			wantRemembered: 2,
		},
		{
			name:           "set at the bound short of one window later",
			maxIDs:         2,
			steps:          []step{{1, 100, late, nil}, {2, 100, late, nil}, {3, 219, late, ErrReplayWindowFull}},
			wantRemembered: 2,
		},
		{
			name:           "set at the bound cleared one window later",
			maxIDs:         2,
			steps:          []step{{1, 100, late, nil}, {2, 100, late, nil}, {3, 220, late, nil}},
			wantRemembered: 1,
		},
		{
			name:           "full refusal keeps high",
			maxIDs:         2,
			steps:          []step{{1, 100, late, nil}, {2, 100, late, nil}, {3, 219, late, ErrReplayWindowFull}, {4, 99, late, ErrReplayWindowFull}},
			wantRemembered: 2,
		},
		{
			name:           "replay refusal keeps high",
			maxIDs:         8,
			steps:          []step{{1, 100, late, nil}, {1, 500, late, ErrRequestReplayed}, {2, 100, late, nil}},
			wantRemembered: 2,
		},
		{
			name:           "full refusal remembers nothing",
			maxIDs:         1,
			steps:          []step{{1, 100, late, nil}, {2, 100, late, ErrReplayWindowFull}, {2, 100, late, ErrReplayWindowFull}},
			wantRemembered: 1,
		},
		{
			name:           "high below one window expires nothing",
			maxIDs:         8,
			steps:          []step{{1, 119, late, nil}, {2, 0, late, nil}},
			wantRemembered: 2,
		},
		{
			name:           "high at one window expires timestamp zero",
			maxIDs:         8,
			steps:          []step{{1, 120, late, nil}, {2, 0, late, ErrRequestExpired}},
			wantRemembered: 1,
		},
		{
			name:           "uint64 maximum",
			maxIDs:         8,
			steps:          []step{{1, math.MaxUint64, late, nil}, {2, math.MaxUint64 - 119, late, nil}, {3, math.MaxUint64 - 120, late, ErrRequestExpired}},
			wantRemembered: 2,
		},
		{
			name:           "kept id wins over expiry",
			maxIDs:         8,
			steps:          []step{{1, 200, late, nil}, {1, 50, late, ErrRequestReplayed}},
			wantRemembered: 1,
		},
		{
			name:           "kept id wins over clock skew",
			maxIDs:         8,
			steps:          []step{{1, 100, 100, nil}, {1, 1000, 100, ErrRequestReplayed}},
			wantRemembered: 1,
		},
		{
			name:           "at most the clock lead",
			maxIDs:         8,
			steps:          []step{{1, 160, 100, nil}},
			wantRemembered: 1,
		},
		{
			name:           "beyond the clock lead",
			maxIDs:         8,
			steps:          []step{{1, 161, 100, ErrClockSkew}},
			wantRemembered: 0,
		},
		{
			name:           "expiry wins over clock skew after the clock went back",
			maxIDs:         8,
			steps:          []step{{1, 300, 300, nil}, {2, 180, 0, ErrRequestExpired}},
			wantRemembered: 1,
		},
		{
			name:           "clock skew wins over a full set",
			maxIDs:         1,
			steps:          []step{{1, 100, 100, nil}, {2, 200, 100, ErrClockSkew}},
			wantRemembered: 1,
		},
		{
			name:           "clock skew refusal keeps high",
			maxIDs:         8,
			steps:          []step{{1, 200, 200, nil}, {2, 1000, 200, ErrClockSkew}, {3, 81, 200, nil}},
			wantRemembered: 2,
		},
		{
			name:           "service clock at zero",
			maxIDs:         8,
			steps:          []step{{1, 60, 0, nil}, {2, 61, 0, ErrClockSkew}},
			wantRemembered: 1,
		},
		{
			name:           "service clock at the uint64 maximum",
			maxIDs:         8,
			steps:          []step{{1, math.MaxUint64, math.MaxUint64, nil}},
			wantRemembered: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := NewReplayWindow(tt.maxIDs)
			for i, s := range tt.steps {
				if checked := w.Check(RequestID{s.id}, s.timestamp, s.now); !errors.Is(checked, s.want) {
					t.Fatalf("step %d: Check(id %d, %d, now %d) = %v, want %v", i, s.id, s.timestamp, s.now, checked, s.want)
				}
				err := w.Accept(RequestID{s.id}, s.timestamp, s.now)
				if !errors.Is(err, s.want) {
					t.Fatalf("step %d: Accept(id %d, %d, now %d) = %v, want %v", i, s.id, s.timestamp, s.now, err, s.want)
				}
			}
			if got := len(w.ids); got != tt.wantRemembered {
				t.Fatalf("remembered IDs = %d, want %d", got, tt.wantRemembered)
			}
		})
	}
}

// TestKeyReplayWindowAccept: a router key's window also refuses a timestamp
// the whole window behind the service clock, after a kept ID and before the
// clock lead, and only ever refuses with it.
func TestKeyReplayWindowAccept(t *testing.T) {
	type step struct {
		id        byte
		timestamp uint64
		now       uint64
		want      error
	}
	tests := []struct {
		name           string
		maxIDs         int
		steps          []step
		wantRemembered int
	}{
		{
			name:           "the window behind the clock",
			maxIDs:         8,
			steps:          []step{{1, 100, 220, ErrRequestExpired}},
			wantRemembered: 0,
		},
		{
			name:           "short of the window behind the clock",
			maxIDs:         8,
			steps:          []step{{1, 101, 220, nil}},
			wantRemembered: 1,
		},
		{
			name:           "kept id wins over the clock",
			maxIDs:         8,
			steps:          []step{{1, 100, 100, nil}, {1, 100, 300, ErrRequestReplayed}},
			wantRemembered: 1,
		},
		{
			name:           "behind the clock wins over a full set",
			maxIDs:         1,
			steps:          []step{{1, 100, 100, nil}, {2, 100, 220, ErrRequestExpired}},
			wantRemembered: 1,
		},
		{
			name:           "refusal behind the clock keeps state",
			maxIDs:         8,
			steps:          []step{{1, 100, 100, nil}, {2, 100, 220, ErrRequestExpired}, {3, 101, 220, nil}},
			wantRemembered: 2,
		},
		{
			name:           "clock lead still applies",
			maxIDs:         8,
			steps:          []step{{1, 161, 100, ErrClockSkew}},
			wantRemembered: 0,
		},
		{
			name:           "service clock below one window",
			maxIDs:         8,
			steps:          []step{{1, 0, 119, nil}},
			wantRemembered: 1,
		},
		{
			name:           "service clock at the uint64 maximum",
			maxIDs:         8,
			steps:          []step{{1, math.MaxUint64 - 120, math.MaxUint64, ErrRequestExpired}, {2, math.MaxUint64 - 119, math.MaxUint64, nil}},
			wantRemembered: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := NewKeyReplayWindow(tt.maxIDs)
			for i, s := range tt.steps {
				if err := w.Accept(RequestID{s.id}, s.timestamp, s.now); !errors.Is(err, s.want) {
					t.Fatalf("step %d: Accept(id %d, %d, now %d) = %v, want %v", i, s.id, s.timestamp, s.now, err, s.want)
				}
			}
			if got := w.Len(); got != tt.wantRemembered {
				t.Fatalf("remembered IDs = %d, want %d", got, tt.wantRemembered)
			}
		})
	}
	if err := NewReplayWindow(8).Accept(RequestID{1}, 100, 220); err != nil {
		t.Fatalf("session window Accept(100, now 220) = %v, want nil: the clock floor is a router key's", err)
	}
}

func TestReplayWindowGrowth(t *testing.T) {
	tests := []struct {
		name      string
		accepted  []uint64
		timestamp uint64
		want      int
	}{
		{name: "empty window", timestamp: 100, want: 1},
		{name: "same second", accepted: []uint64{100}, timestamp: 100, want: 1},
		{name: "older within the window", accepted: []uint64{200}, timestamp: 81, want: 1},
		{name: "one window later forgets two", accepted: []uint64{100, 100}, timestamp: 220, want: -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := NewReplayWindow(8)
			for i, timestamp := range tt.accepted {
				if err := w.Accept(RequestID{byte(i + 1)}, timestamp, timestamp); err != nil {
					t.Fatal(err)
				}
			}
			before := w.Len()
			if got := w.Growth(tt.timestamp); got != tt.want {
				t.Fatalf("Growth(%d) = %d, want %d", tt.timestamp, got, tt.want)
			}
			if err := w.Accept(RequestID{0xff}, tt.timestamp, tt.timestamp); err != nil {
				t.Fatal(err)
			}
			if got := w.Len() - before; got != tt.want {
				t.Fatalf("Len() grew by %d after Accept(%d), want %d", got, tt.timestamp, tt.want)
			}
		})
	}
}

// TestReplayWindowShrinksItsTable: IDs expiring a few at a time still
// reallocate the table once fewer than half its peak remain, and the IDs kept
// are still refused.
func TestReplayWindowShrinksItsTable(t *testing.T) {
	w := NewReplayWindow(1000)
	next := byte(0)
	for second := uint64(1); second <= 4; second++ {
		for range 10 {
			if err := w.Accept(RequestID{next}, second, second); err != nil {
				t.Fatalf("Accept(id %d, %d) = %v, want nil", next, second, err)
			}
			next++
		}
	}
	table := reflect.ValueOf(w.ids).UnsafePointer()
	// Each step expires one second's 10 IDs, so no step drops half of what
	// it starts with; the third leaves 12 of the peak 40.
	for step, timestamp := range []uint64{1 + ReplayWindowSeconds, 2 + ReplayWindowSeconds, 3 + ReplayWindowSeconds} {
		if err := w.Accept(RequestID{next}, timestamp, timestamp); err != nil {
			t.Fatalf("step %d: Accept(id %d, %d) = %v, want nil", step, next, timestamp, err)
		}
		next++
	}
	if reflect.ValueOf(w.ids).UnsafePointer() == table {
		t.Fatalf("table kept after Len() fell to %d of a peak of 40, want a new one", w.Len())
	}
	if err := w.Accept(RequestID{30}, 4+ReplayWindowSeconds-1, 4+ReplayWindowSeconds); !errors.Is(err, ErrRequestReplayed) {
		t.Fatalf("Accept(kept id 30) = %v, want ErrRequestReplayed", err)
	}
}

// TestReplayWindowKeepsItsTableWhileHalfRemains: forgetting IDs keeps the
// table while at least half the peak remains, exactly half included.
func TestReplayWindowKeepsItsTableWhileHalfRemains(t *testing.T) {
	w := NewReplayWindow(1000)
	next := byte(0)
	accept := func(timestamp uint64) {
		t.Helper()
		if err := w.Accept(RequestID{next}, timestamp, timestamp); err != nil {
			t.Fatalf("Accept(id %d, %d) = %v, want nil", next, timestamp, err)
		}
		next++
	}
	// Seconds 1 to 4 hold 10, 11, 10 and 9 IDs: a peak of 40.
	for i, n := range []int{10, 11, 10, 9} {
		for range n {
			accept(uint64(i + 1))
		}
	}
	table := reflect.ValueOf(w.ids).UnsafePointer()
	steps := []struct {
		timestamp uint64
		remaining int
		kept      bool
	}{
		{timestamp: 1 + ReplayWindowSeconds, remaining: 30, kept: true},
		{timestamp: 2 + ReplayWindowSeconds, remaining: 20, kept: true},
		{timestamp: 3 + ReplayWindowSeconds, remaining: 11, kept: false},
	}
	for _, step := range steps {
		accept(step.timestamp)
		if w.Len() != step.remaining+1 {
			t.Fatalf("Len() after accepting at %d = %d, want %d", step.timestamp, w.Len(), step.remaining+1)
		}
		if kept := reflect.ValueOf(w.ids).UnsafePointer() == table; kept != step.kept {
			t.Fatalf("table kept with %d of a peak of 40 remaining = %t, want %t", step.remaining, kept, step.kept)
		}
	}
}

func TestNewReplayWindowRejectsEmptyBound(t *testing.T) {
	for _, maxIDs := range []int{0, -1} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("NewReplayWindow(%d) did not panic, want a panic", maxIDs)
				}
			}()
			NewReplayWindow(maxIDs)
		}()
	}
}
