package overenc

import (
	"errors"
	"math"
	"testing"
)

func TestReplayWindowAccept(t *testing.T) {
	type step struct {
		id        byte
		timestamp uint64
		want      error
	}
	tests := []struct {
		name           string
		maxIDs         int
		steps          []step
		wantRemembered int
	}{
		{
			name:           "first request",
			maxIDs:         8,
			steps:          []step{{1, 100, nil}},
			wantRemembered: 1,
		},
		{
			name:           "equal timestamp",
			maxIDs:         8,
			steps:          []step{{1, 100, nil}, {2, 100, nil}},
			wantRemembered: 2,
		},
		{
			name:           "older within window",
			maxIDs:         8,
			steps:          []step{{1, 200, nil}, {2, 81, nil}},
			wantRemembered: 2,
		},
		{
			name:           "exactly at window edge",
			maxIDs:         8,
			steps:          []step{{1, 200, nil}, {2, 80, ErrRequestReplayed}},
			wantRemembered: 1,
		},
		{
			name:           "replayed id",
			maxIDs:         8,
			steps:          []step{{1, 100, nil}, {1, 100, ErrRequestReplayed}},
			wantRemembered: 1,
		},
		{
			name:           "replay after eviction",
			maxIDs:         8,
			steps:          []step{{1, 100, nil}, {2, 220, nil}, {1, 100, ErrRequestReplayed}},
			wantRemembered: 1,
		},
		{
			name:           "high raise evicts",
			maxIDs:         8,
			steps:          []step{{1, 100, nil}, {2, 150, nil}, {3, 250, nil}},
			wantRemembered: 2,
		},
		{
			name:           "set at the bound with the same timestamp",
			maxIDs:         2,
			steps:          []step{{1, 100, nil}, {2, 100, nil}, {3, 100, ErrReplayWindowFull}},
			wantRemembered: 2,
		},
		{
			name:           "set at the bound short of one window later",
			maxIDs:         2,
			steps:          []step{{1, 100, nil}, {2, 100, nil}, {3, 219, ErrReplayWindowFull}},
			wantRemembered: 2,
		},
		{
			name:           "set at the bound cleared one window later",
			maxIDs:         2,
			steps:          []step{{1, 100, nil}, {2, 100, nil}, {3, 220, nil}},
			wantRemembered: 1,
		},
		{
			name:           "full refusal keeps high",
			maxIDs:         2,
			steps:          []step{{1, 100, nil}, {2, 100, nil}, {3, 219, ErrReplayWindowFull}, {4, 99, ErrReplayWindowFull}},
			wantRemembered: 2,
		},
		{
			name:           "replay refusal keeps high",
			maxIDs:         8,
			steps:          []step{{1, 100, nil}, {1, 500, ErrRequestReplayed}, {2, 100, nil}},
			wantRemembered: 2,
		},
		{
			name:           "full refusal remembers nothing",
			maxIDs:         1,
			steps:          []step{{1, 100, nil}, {2, 100, ErrReplayWindowFull}, {2, 100, ErrReplayWindowFull}},
			wantRemembered: 1,
		},
		{
			name:           "high below one window expires nothing",
			maxIDs:         8,
			steps:          []step{{1, 119, nil}, {2, 0, nil}},
			wantRemembered: 2,
		},
		{
			name:           "high at one window expires timestamp zero",
			maxIDs:         8,
			steps:          []step{{1, 120, nil}, {2, 0, ErrRequestReplayed}},
			wantRemembered: 1,
		},
		{
			name:           "uint64 maximum",
			maxIDs:         8,
			steps:          []step{{1, math.MaxUint64, nil}, {2, math.MaxUint64 - 119, nil}, {3, math.MaxUint64 - 120, ErrRequestReplayed}},
			wantRemembered: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := NewReplayWindow(tt.maxIDs)
			for i, s := range tt.steps {
				err := w.Accept(RequestID{s.id}, s.timestamp)
				if !errors.Is(err, s.want) {
					t.Fatalf("step %d: Accept(id %d, %d) = %v, want %v", i, s.id, s.timestamp, err, s.want)
				}
			}
			if got := len(w.ids); got != tt.wantRemembered {
				t.Fatalf("remembered IDs = %d, want %d", got, tt.wantRemembered)
			}
		})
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
