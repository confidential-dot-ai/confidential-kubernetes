//go:build linux

package apart

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// tree is where the kernel is told of processors to set apart: the cgroup
// tree, and its own files of processors and of interrupts.
type tree struct {
	cgroups, online, irqs string
}

// kernelFile is the mode a file of the kernel's is written with: the kernel
// has made each of them, and the mode makes none.
const kernelFile = 0o644

// guest is a guest's own.
var guest = tree{cgroups: "/sys/fs/cgroup", online: "/sys/devices/system/cpu/online", irqs: "/proc/irq"}

func set(keep int) (int, func() (Back, error), error) { return guest.set(keep) }

func (t tree) set(keep int) (int, func() (Back, error), error) {
	online, err := os.ReadFile(t.online)
	if err != nil {
		return 0, nil, err
	}
	all, err := processorList(strings.TrimSpace(string(online)))
	if err != nil {
		return 0, nil, fmt.Errorf("the processors the kernel has up, %q: %w", strings.TrimSpace(string(online)), err)
	}
	if keep < 1 || len(all) <= keep {
		return 0, nil, nil
	}
	kept, others := listOf(all[:keep]), listOf(all[keep:])
	group := filepath.Join(t.cgroups, Group)
	if err := os.Mkdir(group, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return 0, nil, fmt.Errorf("a cgroup for the processors set apart: %w", err)
	}
	undo := func() { _ = os.Remove(group) }
	cpus := filepath.Join(group, "cpuset.cpus")
	if _, err := os.Stat(cpus); err != nil {
		// The root hands its children no cpusets yet. It may, with tasks of
		// its own in it, which no other cgroup may.
		if err := os.WriteFile(filepath.Join(t.cgroups, "cgroup.subtree_control"), []byte("+cpuset"), kernelFile); err != nil {
			undo()
			return 0, nil, fmt.Errorf("give the root's cgroups their own processors: %w", err)
		}
	}
	if err := os.WriteFile(cpus, []byte(others), kernelFile); err != nil {
		undo()
		return 0, nil, fmt.Errorf("name the processors to set apart: %w", err)
	}
	partition := filepath.Join(group, "cpuset.cpus.partition")
	if err := os.WriteFile(partition, []byte("isolated"), kernelFile); err != nil {
		undo()
		return 0, nil, fmt.Errorf("set processors %s apart: %w", others, err)
	}
	// The kernel takes the word and says in the same file whether it held.
	if state, err := os.ReadFile(partition); err != nil || strings.TrimSpace(string(state)) != "isolated" {
		_ = os.WriteFile(partition, []byte("member"), kernelFile)
		undo()
		return 0, nil, fmt.Errorf("the kernel did not set processors %s apart: it says %q", others, strings.TrimSpace(string(state)))
	}
	// The interrupts that may go to any processor go to the ones kept. The
	// kernel refuses the others, which are each tied to the processor whose
	// work they answer, and no work starts on a processor set apart. One
	// that goes to the ones kept already, by where the kernel says it is
	// delivered, is left alone: moving an interrupt is a message to its
	// device, there and back.
	was := map[string][]byte{}
	lists, _ := filepath.Glob(filepath.Join(t.irqs, "[0-9]*", "smp_affinity_list"))
	for _, list := range lists {
		before, err := os.ReadFile(list)
		if err != nil || within(strings.TrimSpace(string(before)), all[:keep]) {
			continue
		}
		if delivered, err := os.ReadFile(filepath.Join(filepath.Dir(list), "effective_affinity_list")); err == nil && within(strings.TrimSpace(string(delivered)), all[:keep]) {
			continue
		}
		if os.WriteFile(list, []byte(kept), kernelFile) == nil {
			was[list] = before
		}
	}
	// Where a new interrupt goes: this one is a mask.
	mask := filepath.Join(t.irqs, "default_smp_affinity")
	if before, err := os.ReadFile(mask); err == nil && os.WriteFile(mask, []byte(maskOf(all[:keep])), kernelFile) == nil {
		was[mask] = before
	}
	back := func() (Back, error) {
		// One thread takes every step, so that its clock counts each.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		came := Back{Processors: len(all) - keep, Steered: len(was)}
		var err error
		came.Dissolve = step(func() { err = os.WriteFile(partition, []byte("member"), kernelFile) })
		came.Removal = step(func() {
			if removed := os.Remove(group); err == nil {
				err = removed
			}
		})
		came.Interrupts = step(func() {
			for list, before := range was {
				_ = os.WriteFile(list, before, kernelFile)
			}
		})
		return came, err
	}
	return len(all) - keep, back, nil
}

// step takes one step on the calling thread, which its caller has locked.
func step(take func()) Step {
	began, ran := time.Now(), threadRan()
	take()
	return Step{Took: time.Since(began), Ran: threadRan() - ran}
}

// threadRan is what the calling thread has run, by the kernel's clock for
// it: 0 where the kernel has none.
func threadRan() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts) != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}

// processorList reads the kernel's list of processors, as in "0-3,8".
func processorList(list string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(list, ",") {
		first, last, ranged := strings.Cut(part, "-")
		from, err := strconv.Atoi(first)
		if err != nil {
			return nil, err
		}
		to := from
		if ranged {
			if to, err = strconv.Atoi(last); err != nil {
				return nil, err
			}
		}
		if to < from || to-from > 4096 {
			return nil, fmt.Errorf("no range of processors: %q", part)
		}
		for cpu := from; cpu <= to; cpu++ {
			out = append(out, cpu)
		}
	}
	return out, nil
}

// within reports whether every processor of a list the kernel wrote is one
// of cpus. A list that cannot be read is not.
func within(list string, cpus []int) bool {
	named, err := processorList(list)
	if err != nil || len(named) == 0 {
		return false
	}
	for _, cpu := range named {
		if !slices.Contains(cpus, cpu) {
			return false
		}
	}
	return true
}

// listOf writes processors as the kernel reads a list of them.
func listOf(cpus []int) string {
	parts := make([]string, len(cpus))
	for i, cpu := range cpus {
		parts[i] = strconv.Itoa(cpu)
	}
	return strings.Join(parts, ",")
}

// maskOf writes processors as the kernel reads a mask of them, in
// hexadecimal: of the first 64.
func maskOf(cpus []int) string {
	var mask uint64
	for _, cpu := range cpus {
		if cpu < 64 {
			mask |= 1 << cpu
		}
	}
	return strconv.FormatUint(mask, 16)
}
