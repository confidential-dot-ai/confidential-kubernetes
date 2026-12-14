//go:build linux

package apart

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What the kernel is told: the processors beyond the first in a partition
// of their own, the interrupts that can be steered on the first, and all of
// it undone when the processors are brought back.
func TestSetTellsTheKernelAndTakesItBack(t *testing.T) {
	dir := t.TempDir()
	tree := tree{cgroups: filepath.Join(dir, "cgroup"), online: filepath.Join(dir, "online"), irqs: filepath.Join(dir, "irq")}
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(data))
	}
	if err := os.MkdirAll(tree.cgroups, 0o755); err != nil {
		t.Fatal(err)
	}
	write(tree.online, "0-3\n")
	write(filepath.Join(tree.irqs, "24", "smp_affinity_list"), "0-3\n")
	write(filepath.Join(tree.irqs, "25", "smp_affinity_list"), "2\n")
	// One that may go to any processor and is delivered to the first: it
	// stays as it is.
	write(filepath.Join(tree.irqs, "28", "smp_affinity_list"), "0-3\n")
	write(filepath.Join(tree.irqs, "28", "effective_affinity_list"), "0\n")
	// One that goes to the first already: it is not moved, which a file
	// that cannot be written would refuse.
	there := filepath.Join(tree.irqs, "27", "smp_affinity_list")
	write(there, "0\n")
	if err := os.Chmod(there, 0o444); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(tree.irqs, "default_smp_affinity"), "f\n")
	// One the kernel will not steer: it cannot be written.
	managed := filepath.Join(tree.irqs, "26", "smp_affinity_list")
	write(managed, "3\n")
	if err := os.Chmod(managed, 0o444); err != nil {
		t.Fatal(err)
	}

	others, back, err := tree.set(1)
	if err != nil || others != 3 || back == nil {
		t.Fatalf("set apart: %d, %v", others, err)
	}
	group := filepath.Join(tree.cgroups, Group)
	// A root that handed its children no cpusets is told to.
	if got := read(filepath.Join(tree.cgroups, "cgroup.subtree_control")); got != "+cpuset" {
		t.Fatalf("the root was told %q of its controllers", got)
	}
	if got := read(filepath.Join(group, "cpuset.cpus")); got != "1,2,3" {
		t.Fatalf("the processors set apart are %q", got)
	}
	if got := read(filepath.Join(group, "cpuset.cpus.partition")); got != "isolated" {
		t.Fatalf("their partition is %q", got)
	}
	for irq, want := range map[string]string{"24": "0", "25": "0", "27": "0", "28": "0-3"} {
		if got := read(filepath.Join(tree.irqs, irq, "smp_affinity_list")); got != want {
			t.Fatalf("interrupt %s goes to %q, want %q", irq, got, want)
		}
	}
	if got := read(filepath.Join(tree.irqs, "default_smp_affinity")); got != "1" {
		t.Fatalf("a new interrupt goes to mask %q", got)
	}
	if os.Getuid() != 0 {
		if got := read(managed); got != "3" {
			t.Fatalf("an interrupt the kernel does not steer goes to %q", got)
		}
	}
	// A test's tree is no cgroup tree: the group keeps its files, so its
	// removal fails, which is the one error looked past here.
	// Steered: interrupts 24 and 25 and the mask for new ones, and as root
	// the one whose file refuses everyone else.
	steered := 3
	if os.Getuid() == 0 {
		steered = 4
	}
	if came, _ := back(); came.Processors != 3 || came.Steered != steered {
		t.Fatalf("brought back %+v, want 3 processors and %d interrupts", came, steered)
	}
	if got := read(filepath.Join(group, "cpuset.cpus.partition")); got != "member" {
		t.Fatalf("after they are back their partition is %q", got)
	}
	for irq, want := range map[string]string{"24": "0-3", "25": "2", "27": "0", "28": "0-3"} {
		if got := read(filepath.Join(tree.irqs, irq, "smp_affinity_list")); got != want {
			t.Fatalf("after they are back interrupt %s goes to %q, want %q", irq, got, want)
		}
	}
	if got := read(filepath.Join(tree.irqs, "default_smp_affinity")); got != "f" {
		t.Fatalf("after they are back a new interrupt goes to mask %q", got)
	}

	// A guest with no processor beyond the ones kept has none to set apart,
	// and a kernel that does not hold the partition is an error.
	if others, back, err := tree.set(4); others != 0 || back != nil || err != nil {
		t.Fatalf("a guest of four that keeps four: %d, %v", others, err)
	}
	write(tree.online, "0\n")
	if others, back, err := tree.set(1); others != 0 || back != nil || err != nil {
		t.Fatalf("a guest of one: %d, %v", others, err)
	}
	for list, kept := range map[string]bool{"0": true, "0-1": true, "1": true, "0-2": false, "3": false, "": false, "x": false} {
		if got := within(list, []int{0, 1}); got != kept {
			t.Fatalf("the list %q within the first two processors: %v", list, got)
		}
	}
	for list, want := range map[string]string{"0-3,8": "0,1,2,3,8", "5": "5"} {
		cpus, err := processorList(list)
		if err != nil || listOf(cpus) != want {
			t.Fatalf("the list %q reads as %v, %v", list, cpus, err)
		}
	}
	if _, err := processorList("3-1"); err == nil {
		t.Fatal("a range that runs backwards was read")
	}
}

// On a kernel of its own, with C8S_TEST_APART=1 (it sets this machine's
// processors apart for a moment): a process that started while the others
// were apart has the first alone, gets the others the moment they are back,
// and one started after counts them all.
func TestProcessorsSetApartComeBackToWhatRuns(t *testing.T) {
	if os.Getenv("C8S_TEST_APART") != "1" || os.Getuid() != 0 {
		t.Skip("sets this machine's processors apart: for root, with C8S_TEST_APART=1")
	}
	allowed := func(pid string) string {
		t.Helper()
		status, err := os.ReadFile("/proc/" + pid + "/status")
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(status), "\n") {
			if rest, ok := strings.CutPrefix(line, "Cpus_allowed_list:"); ok {
				return strings.TrimSpace(rest)
			}
		}
		t.Fatal("the kernel names no processors for the process")
		return ""
	}
	online, err := os.ReadFile(guest.online)
	if err != nil {
		t.Fatal(err)
	}
	every := strings.TrimSpace(string(online))
	// A machine whose root handed out no cpusets has it so again after.
	control := filepath.Join(guest.cgroups, "cgroup.subtree_control")
	if handed, err := os.ReadFile(control); err == nil && !strings.Contains(" "+strings.TrimSpace(string(handed))+" ", " cpuset ") {
		defer func() {
			// The kernel may still be taking the group down.
			var err error
			for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if err = os.WriteFile(control, []byte("-cpuset"), kernelFile); err == nil || time.Now().After(deadline) {
					break
				}
			}
			if err != nil {
				t.Logf("the root still hands out cpusets: %v", err)
			}
		}()
	}
	others, back, err := Set(1)
	if err != nil {
		t.Fatalf("set apart: %v", err)
	}
	if others == 0 {
		t.Skip("this machine has one processor")
	}
	undone := false
	defer func() {
		if !undone {
			_, _ = back()
		}
	}()
	// A process of a cgroup below the root's, as a session's are: this
	// test's own child.
	waiting := exec.Command("sleep", "30")
	if err := waiting.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = waiting.Process.Kill(); _ = waiting.Wait() }()
	pid := strconv.Itoa(waiting.Process.Pid)
	var early string
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if early = allowed(pid); early == "0" || time.Now().After(deadline) {
			break
		}
	}
	began := time.Now()
	came, err := back()
	undone = true
	took := time.Since(began)
	if err != nil || came.Processors != others {
		t.Fatalf("bring back: %+v, %v", came, err)
	}
	if came.Dissolve.Took <= 0 || came.Dissolve.Took+came.Removal.Took+came.Interrupts.Took > took {
		t.Fatalf("the steps of bringing them back took %+v, and the whole %s", came, took)
	}
	// A step's thread runs no longer than the step takes, to the clocks'
	// own grain.
	for name, s := range map[string]Step{"dissolve": came.Dissolve, "removal": came.Removal, "interrupts": came.Interrupts} {
		if s.Ran < 0 || s.Ran > s.Took+time.Millisecond {
			t.Fatalf("the %s took %s and its thread ran %s", name, s.Took, s.Ran)
		}
	}
	t.Logf("%d processors were apart, a process started then had %q, and they were back in %s: %+v", others, early, took, came)
	if early != "0" {
		t.Fatalf("a process started while the others were apart has processors %q, want the first alone", early)
	}
	if got := allowed(pid); got != every {
		t.Fatalf("with the others back, the process has processors %q, want %q", got, every)
	}
	counted, err := exec.Command("nproc").Output()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(counted)), strconv.Itoa(others+1); got != want {
		t.Fatalf("a process started after counts %s processors, want %s", got, want)
	}
}
