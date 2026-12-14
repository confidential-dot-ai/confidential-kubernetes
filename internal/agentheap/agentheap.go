// Package agentheap keeps a guest agent's collector out of a session's
// start.
//
// An agent's live heap is a couple of megabytes, and taking a bind
// allocates under three, most of it the documents the agent reads and
// writes once. With the runtime's own target, a heap of twice what is live,
// every bind ran into a collection, on the one processor a session starts
// on. An agent that sets Target, collects before its guest is offered and
// keeps Room while it waits has what a bind needs when one comes, and its
// session's start pays for no collection: the collecting is done a little
// earlier, while the guest waits. What it costs is memory: under the target
// the runtime lets a small heap grow to sixteen megabytes before it collects
// it, where it let it grow to four. A guest that waits is kept to about
// half of that by the room it keeps.
package agentheap

import (
	"runtime"
	"runtime/debug"
	"runtime/metrics"
)

const (
	// Target is the heap target, as a percentage of what is live after a
	// collection (GOGC): five times what is live, and sixteen megabytes
	// where that is less.
	Target = 400
	// Room is what a bind needs of the heap before the next collection:
	// what taking one allocates, with a margin.
	Room = 4 << 20
)

// SetTarget gives this process the target.
func SetTarget() { debug.SetGCPercent(Target) }

// Collect collects what the guest's boot and its work ahead of a session
// left on the heap. An agent calls it before its guest is offered, when a
// boot has the time for it.
func Collect() { runtime.GC() }

// KeepRoom collects if the heap has less than Room left before its next
// collection, and reports whether it did. An agent calls it once it has
// answered a request that comes before a session: a guest that waits is
// asked for its state and its evidence, and each answer takes some of the
// heap.
func KeepRoom() bool {
	if left() >= Room {
		return false
	}
	runtime.GC()
	return true
}

// left is how much the process may still allocate before its next
// collection begins, at the least. The runtime begins one before the heap
// reaches its goal, and no sooner than seven tenths of the way from what
// was live to the goal.
func left() int64 {
	samples := []metrics.Sample{
		{Name: "/gc/heap/goal:bytes"},
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
	}
	metrics.Read(samples)
	for _, sample := range samples {
		if sample.Value.Kind() != metrics.KindUint64 {
			// A runtime that does not say: nothing is taken to be left.
			return 0
		}
	}
	goal, live, held := int64(samples[0].Value.Uint64()), int64(samples[1].Value.Uint64()), int64(samples[2].Value.Uint64())
	if live > goal {
		live = goal
	}
	return live + (goal-live)*7/10 - held
}
