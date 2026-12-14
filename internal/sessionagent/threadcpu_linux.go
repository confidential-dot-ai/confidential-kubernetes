//go:build linux

package sessionagent

import (
	"time"

	"golang.org/x/sys/unix"
)

// threadCPU is the processor time the calling thread has had, by its own
// clock. Its caller keeps the goroutine on that thread.
func threadCPU() time.Duration {
	var now unix.Timespec
	if unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &now) != nil {
		return 0
	}
	return time.Duration(now.Nano())
}

// agentTimes is the processor time this process has had, as the kernel
// splits it between the process's own code and the kernel's work for it.
func agentTimes() (user, system time.Duration) {
	var usage unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &usage) != nil {
		return 0, 0
	}
	return time.Duration(usage.Utime.Nano()), time.Duration(usage.Stime.Nano())
}
