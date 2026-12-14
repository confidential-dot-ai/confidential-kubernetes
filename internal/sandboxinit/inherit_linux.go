//go:build linux

package sandboxinit

import (
	"math"

	"golang.org/x/sys/unix"
)

// inheritNothing marks every descriptor this program was started with,
// beyond its standard three, to close at an exec: the two a runtime preserves
// for it, and any that whoever started the runtime left open. It reports
// whether the kernel did so: one that cannot (before 5.11) marks none this
// program does not know of, and this program runs nothing there.
func inheritNothing() bool {
	return unix.CloseRange(ProgramFD, math.MaxUint32, unix.CLOSE_RANGE_CLOEXEC) == nil
}
