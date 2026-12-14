//go:build linux

package sandboxinit

import "golang.org/x/sys/unix"

// defaultTimerSlack is the timer slack the kernel gives a thread nobody set
// one for, in nanoseconds. It is written as a number: asking the kernel for
// "the default" gives a thread its starter's slack back.
const defaultTimerSlack = 50_000

// kernelTimers gives the calling thread, and so the process it becomes, the
// kernel's own timer slack. An agent that gave its threads more starts the
// runtime from a thread it set back first; this is the second guard.
func kernelTimers() {
	_ = unix.Prctl(unix.PR_SET_TIMERSLACK, defaultTimerSlack, 0, 0, 0)
}
