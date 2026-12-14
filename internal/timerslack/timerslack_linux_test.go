//go:build linux

package timerslack

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A program's own threads take the timer slack it is given, and what it
// starts for itself has it too. What it starts for a session starts with
// the kernel's own, from a thread that has the program's again afterwards.
func TestWhatASessionRunsKeepsTheKernelsTimerSlack(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("a thread sets another's timer slack with CAP_SYS_NICE alone: for root, as an agent is in its guest")
	}
	// A process says its own slack.
	said := func(start func(func() error) error) string {
		t.Helper()
		cmd := exec.Command("cat", "/proc/self/timerslack_ns")
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := start(cmd.Start); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out.String())
	}
	plain := func(start func() error) error { return start() }
	// The test's own process as it was.
	t.Cleanup(func() { _ = reset() })
	if got := said(StartWithDefault); got != "50000" {
		t.Fatalf("before the program took any slack, a session's process has %s ns", got)
	}
	if err := Set(time.Millisecond); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if got := said(plain); got != "1000000" {
			t.Fatalf("a process the program starts for itself has a timer slack of %s ns, want the program's millisecond", got)
		}
		if got := said(StartWithDefault); got != "50000" {
			t.Fatalf("a process the program starts for a session has a timer slack of %s ns, want the kernel's 50000", got)
		}
	}
}

// A slack of nothing leaves the threads as they are.
func TestNoSlackChangesNothing(t *testing.T) {
	before, err := os.ReadFile("/proc/self/timerslack_ns")
	if err != nil {
		t.Skipf("this kernel does not say a thread's timer slack: %v", err)
	}
	if err := Set(0); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile("/proc/self/timerslack_ns")
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("a slack of nothing left %q where %q was: %v", after, before, err)
	}
	ran := false
	if err := StartWithDefault(func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("a start with no slack taken: ran %v, %v", ran, err)
	}
}
