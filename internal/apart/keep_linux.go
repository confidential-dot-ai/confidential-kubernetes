//go:build linux

package apart

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
)

func keepTo(n int) error {
	var set unix.CPUSet
	for cpu := range n {
		set.Set(cpu)
	}
	// A thread started while the others were being kept may have come from
	// one that was not yet: look until a pass finds none it had not kept.
	kept := map[int]bool{}
	for {
		tasks, err := os.ReadDir("/proc/self/task")
		if err != nil {
			return fmt.Errorf("list the program's threads: %w", err)
		}
		found := false
		for _, task := range tasks {
			tid, err := strconv.Atoi(task.Name())
			if err != nil || kept[tid] {
				continue
			}
			// A thread that ended since the listing has nothing to keep.
			if err := unix.SchedSetaffinity(tid, &set); err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("keep the program to %d processors: %w", n, err)
			}
			kept[tid], found = true, true
		}
		if !found {
			return nil
		}
	}
}

func startWide(start func() error) error {
	// A locked thread is none the runtime starts another from.
	runtime.LockOSThread()
	var was unix.CPUSet
	if err := unix.SchedGetaffinity(0, &was); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("read the program's processors: %w", err)
	}
	var all unix.CPUSet
	for cpu := range len(all) * 64 {
		all.Set(cpu)
	}
	// The kernel takes of the set what the guest has.
	if err := unix.SchedSetaffinity(0, &all); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("take the guest's processors for a process: %w", err)
	}
	err := start()
	// A thread that cannot go back stays locked, and so ends with its caller.
	if unix.SchedSetaffinity(0, &was) == nil {
		runtime.UnlockOSThread()
	}
	return err
}
