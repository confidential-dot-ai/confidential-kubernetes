// Package timerslack gives the threads of a guest's agent a timer slack of
// their own, and starts what is a session's with the kernel's.
//
// While an agent's one processor is busy, its runtime's monitor thread
// sleeps 20 microseconds at a time. With the kernel's slack each of those
// sleeps is a timer armed and expired on its own, and in a guest each
// arming and each expiry is an exit to the host. With a millisecond of
// slack they end at the kernel's tick, which is there anyway. What it
// costs: the monitor takes a processor back from a goroutine that blocks in
// a system call up to that much later.
package timerslack

import "time"

// Default is the timer slack the kernel gives a thread nobody set one for:
// what a program of a session's expects.
const Default = 50 * time.Microsecond

// Set gives every thread of the calling program a timer slack of slack, and
// so each thread and process it starts later, which have their starter's.
// A slack of 0 leaves them the kernel's.
func Set(slack time.Duration) error { return set(slack) }

// StartWithDefault calls start, which starts a process, from a thread that
// has the kernel's default timer slack: a process has its starter's, and
// everything of a session's has the slack a program expects, whatever its
// agent gave its own threads.
func StartWithDefault(start func() error) error { return startWithDefault(start) }
