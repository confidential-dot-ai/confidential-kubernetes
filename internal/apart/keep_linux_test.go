//go:build linux

package apart

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// first reports whether this process may run on the machine's first
// processors, as a guest's agent may, and how many it has.
func first(t *testing.T) int {
	t.Helper()
	var allowed unix.CPUSet
	if err := unix.SchedGetaffinity(0, &allowed); err != nil {
		t.Fatal(err)
	}
	n := runtime.NumCPU()
	if n < 2 || allowed.Count() != n || !allowed.IsSet(0) || !allowed.IsSet(n-1) {
		t.Skipf("needs the machine's first %d processors, and two or more of them", n)
	}
	return n
}

// onTheFirst fails the test for each thread of this process that may run
// elsewhere than on the machine's first processor.
func onTheFirst(t *testing.T) {
	t.Helper()
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		status, err := os.ReadFile("/proc/self/task/" + task.Name() + "/status")
		if err != nil {
			// A thread that ended since the listing.
			continue
		}
		if !strings.Contains(string(status), "Cpus_allowed_list:\t0\n") {
			t.Errorf("thread %s may run elsewhere than on the first processor", task.Name())
		}
	}
}

// A program kept to its first processor has one run queue and every one of
// its threads there, and so has whatever it starts. What it starts wide has
// every processor, and the thread that started it is back on the first.
func TestKeepToKeepsEveryThreadAndStartWideGivesAllBack(t *testing.T) {
	n := first(t)
	queues := runtime.GOMAXPROCS(0)
	t.Cleanup(func() {
		if err := KeepTo(n); err != nil {
			t.Errorf("give the test binary its processors back: %v", err)
		}
		runtime.GOMAXPROCS(queues)
	})
	if err := KeepTo(1); err != nil {
		t.Fatal(err)
	}
	if got := runtime.GOMAXPROCS(0); got != 1 {
		t.Errorf("a program kept to one processor has %d run queues", got)
	}
	onTheFirst(t)
	if _, err := exec.LookPath("nproc"); err != nil {
		t.Skipf("no nproc here: %v", err)
	}
	counted := func(start func(func() error) error) string {
		t.Helper()
		cmd := exec.Command("nproc")
		var out strings.Builder
		cmd.Stdout = &out
		if err := start(cmd.Start); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out.String())
	}
	if got := counted(func(start func() error) error { return start() }); got != "1" {
		t.Errorf("a program it started has %s processors", got)
	}
	for range 3 {
		if got := counted(StartWide); got != strconv.Itoa(n) {
			t.Errorf("a program it started wide has %s processors of %d", got, n)
		}
		onTheFirst(t)
	}
}
