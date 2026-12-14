package apart

import "runtime"

// KeepTo keeps the calling program to the guest's first n processors: its
// runtime to as many run queues, and every thread it has to those
// processors. Threads it starts later and processes it starts inherit that.
// An agent kept so wakes no other processor for its own work, whichever the
// guest has up, and what it starts for a session it starts with StartWide.
func KeepTo(n int) error {
	runtime.GOMAXPROCS(n)
	return keepTo(n)
}

// StartWide calls start, which starts a process, from a thread that has
// every processor of the guest. A process has what the thread that started
// it has, and a program kept to fewer has no such thread, so the calling
// one takes them for the start. It takes every processor there can be,
// whichever are up as it asks: the kernel gives the process each of the
// others as it comes back.
func StartWide(start func() error) error { return startWide(start) }
