//go:build linux

package timerslack

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// own is the timer slack of the program's own threads in nanoseconds, or 0
// where it left them the kernel's.
var own atomic.Int64

func set(slack time.Duration) error {
	if slack <= 0 {
		return nil
	}
	text := []byte(strconv.FormatInt(slack.Nanoseconds(), 10))
	// A thread started while the others were being set may have come from
	// one that was not yet: look until a pass finds none it had not set.
	done := map[string]bool{}
	for {
		tasks, err := os.ReadDir("/proc/self/task")
		if err != nil {
			return fmt.Errorf("list the program's threads: %w", err)
		}
		found := false
		for _, task := range tasks {
			if done[task.Name()] {
				continue
			}
			// A thread that ended since the listing has nothing to set.
			if err := os.WriteFile("/proc/"+task.Name()+"/timerslack_ns", text, 0); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("give the program's threads a timer slack of %s: %w", slack, err)
			}
			done[task.Name()], found = true, true
		}
		if !found {
			own.Store(slack.Nanoseconds())
			return nil
		}
	}
}

func startWithDefault(start func() error) error {
	mine := own.Load()
	if mine == 0 {
		return start()
	}
	// A locked thread is none the runtime starts another from.
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_TIMERSLACK, uintptr(Default.Nanoseconds()), 0, 0, 0); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("take the kernel's timer slack for what a session runs: %w", err)
	}
	err := start()
	// A thread that cannot have the program's slack back stays locked, and
	// so ends with its caller.
	if unix.Prctl(unix.PR_SET_TIMERSLACK, uintptr(mine), 0, 0, 0) == nil {
		runtime.UnlockOSThread()
	}
	return err
}

// reset takes the program's threads back to the kernel's slack, for a test.
func reset() error {
	err := set(Default)
	own.Store(0)
	return err
}
