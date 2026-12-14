package agentheap

import (
	"runtime"
	"runtime/debug"
	"testing"
)

// kept holds what a test allocates, so that the collector finds it live.
var kept [][]byte

// A process that has just collected has room for a bind and is left alone.
// One that has allocated most of the way to its next collection collects,
// and has the room again.
func TestKeepRoomCollectsWhereABindWouldMeetACollection(t *testing.T) {
	before := debug.SetGCPercent(Target)
	t.Cleanup(func() {
		kept = nil
		debug.SetGCPercent(before)
		runtime.GC()
	})
	// Enough live that five times it leaves more than a bind's room.
	for range 64 {
		kept = append(kept, make([]byte, 64<<10))
	}
	Collect()
	if room := left(); room < Room {
		t.Fatalf("a process that has just collected has %d bytes left, under a bind's %d", room, Room)
	}
	if KeepRoom() {
		t.Fatal("a process with room for a bind collected")
	}
	var cycles runtime.MemStats
	runtime.ReadMemStats(&cycles)
	// Garbage, until less is left than a bind needs and before the runtime
	// collects on its own.
	for left() >= Room {
		_ = make([]byte, 32<<10)
	}
	var now runtime.MemStats
	runtime.ReadMemStats(&now)
	if now.NumGC != cycles.NumGC {
		t.Skipf("the runtime collected on its own before the room ran out (%d cycles)", now.NumGC-cycles.NumGC)
	}
	if !KeepRoom() {
		t.Fatal("a process with less room than a bind needs did not collect")
	}
	if room := left(); room < Room {
		t.Fatalf("after it collected the process has %d bytes left, under a bind's %d", room, Room)
	}
}
