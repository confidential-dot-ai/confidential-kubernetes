//go:build linux

package sandboxinit_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sandboxinit"
)

// With the variable set, the program under test first has the kernel refuse
// the call that marks every descriptor it was started with.
const withoutCloseRange = "C8S_SANDBOXINIT_TEST_NO_CLOSE_RANGE"

// noFilter is the status the program under test ends with where the machine
// lets it install no filter of system calls.
const noFilter = 4

func init() {
	beforeInit = append(beforeInit, func() {
		if os.Getenv(withoutCloseRange) != "1" {
			return
		}
		// The call's number alone decides: the kernel answers it with "no
		// such call", and lets every other one through.
		filter := []unix.SockFilter{
			{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
			{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SYS_CLOSE_RANGE, Jt: 0, Jf: 1},
			{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
			{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
		}
		program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			os.Exit(noFilter)
		}
		// On every thread the runtime has started by now.
		if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program))); errno != 0 {
			os.Exit(noFilter)
		}
	})
}

// The process an init becomes starts with its standard three and nothing
// else, whatever the init was started with: a descriptor that whoever
// started the runtime left open reaches the init and goes no further.
func TestInitPassesOnNothingItWasStartedWith(t *testing.T) {
	mine, theirs, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer mine.Close()
	out := filepath.Join(t.TempDir(), "out")
	cmd, agent := startHolding(t, []*os.File{theirs})
	theirs.Close()
	send(t, agent, sandboxinit.Process{
		Argv: []string{"sh", "-c", `ls /proc/self/fd | tr '\n' ' ' > "$OUT"`},
		Env:  []string{"PATH=/usr/bin:/bin", "OUT=" + out},
		Cwd:  "/",
	})
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the process ended with %v", err)
	}
	if taken, reason := sandboxinit.ReadAnswer(agent); !taken || reason != "" {
		t.Fatalf("the init answered taken %v, reason %q", taken, reason)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	// Its standard three, and the descriptor ls reads the directory by.
	if held := strings.TrimSpace(string(got)); held != "0 1 2 3" {
		t.Fatalf("the process holds the descriptors %q", held)
	}
}

// An init that was started with one of its standard three closed has
// /dev/null there before it opens anything, so that nothing it opens takes a
// number a command reads or writes as its own: the command finds /dev/null.
func TestInitStartedWithoutAStandardDescriptorHasNullThere(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	agent, theirs := os.NewFile(uintptr(pair[0]), "agent"), os.NewFile(uintptr(pair[1]), "init")
	defer agent.Close()
	self, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	out := filepath.Join(t.TempDir(), "out")
	// No standard input: descriptor 0 is closed as the init starts.
	process, err := os.StartProcess(os.Args[0], []string{os.Args[0]}, &os.ProcAttr{
		Env:   []string{asInit + "=1"},
		Files: []*os.File{nil, null, null, self, theirs},
	})
	if err != nil {
		t.Fatal(err)
	}
	theirs.Close()
	send(t, agent, sandboxinit.Process{
		Argv: []string{"sh", "-c", `readlink /proc/self/fd/0 > "$OUT"; ls /proc/self/fd | tr '\n' ' ' >> "$OUT"`},
		Env:  []string{"PATH=/usr/bin:/bin", "OUT=" + out},
		Cwd:  "/",
	})
	if state, err := process.Wait(); err != nil || !state.Success() {
		t.Fatalf("the process ended with %v, %v", state, err)
	}
	if taken, reason := sandboxinit.ReadAnswer(agent); !taken || reason != "" {
		t.Fatalf("the init answered taken %v, reason %q", taken, reason)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(string(got)), "\n"); len(lines) != 2 || lines[0] != os.DevNull || strings.TrimSpace(lines[1]) != "0 1 2 3" {
		t.Fatalf("the process has %q on its standard input and holds the descriptors %q", lines[0], lines[len(lines)-1])
	}
}

// Where the kernel will not mark what the init was started with, the init
// runs nothing: it ends as it does for a command that was not run, before it
// reads its message, and says nothing.
func TestInitRunsNothingWhereItCannotMarkWhatItInherited(t *testing.T) {
	cmd, agent := startWith(t, withoutCloseRange+"=1")
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	var err error
	select {
	case err = <-ended:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-ended
		t.Fatal("the init went on to wait for its message")
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("the init ended with %v", err)
	}
	if exit.ExitCode() == noFilter {
		t.Skip("this machine lets a test refuse no system call")
	}
	if exit.ExitCode() != sandboxinit.FailureStatus {
		t.Fatalf("the init ended with status %d, want %d", exit.ExitCode(), sandboxinit.FailureStatus)
	}
	if taken, reason := sandboxinit.ReadAnswer(agent); taken || reason != "" {
		t.Fatalf("the init answered taken %v, reason %q", taken, reason)
	}
}

// The process an init becomes has the kernel's own timer slack, whatever
// slack the init was started with: an agent may give its own threads more,
// and a session's program expects none of that.
func TestInitGivesItsProcessTheKernelsTimerSlack(t *testing.T) {
	// The init has its starter's slack: this thread's, for the start.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_TIMERSLACK, 1_000_000, 0, 0, 0); err != nil {
		t.Skipf("this machine sets no timer slack: %v", err)
	}
	out := filepath.Join(t.TempDir(), "out")
	cmd, agent := start(t)
	// The kernel's own back, for the thread and whatever it starts next.
	if err := unix.Prctl(unix.PR_SET_TIMERSLACK, 50_000, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	send(t, agent, sandboxinit.Process{
		Argv: []string{"sh", "-c", `cat /proc/self/timerslack_ns > "$OUT"`},
		Env:  []string{"PATH=/usr/bin:/bin", "OUT=" + out},
		Cwd:  "/",
	})
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the process ended with %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if slack := strings.TrimSpace(string(got)); slack != "50000" {
		t.Fatalf("the process has a timer slack of %s ns, want the kernel's 50000", slack)
	}
}
