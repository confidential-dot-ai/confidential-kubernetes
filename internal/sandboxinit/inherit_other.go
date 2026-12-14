//go:build unix && !linux

package sandboxinit

import "golang.org/x/sys/unix"

// inheritNothing marks the two descriptors a runtime preserves to close at
// an exec. Off Linux, where only tests run, no call marks every other one.
func inheritNothing() bool {
	unix.CloseOnExec(ProgramFD)
	unix.CloseOnExec(ControlFD)
	return true
}
