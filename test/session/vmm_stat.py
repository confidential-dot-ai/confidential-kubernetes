#!/usr/bin/env python3
"""What the VMMs of one side of a burst have cost their host so far.

    vmm_stat.py <side> <when> <burst> <text in the VMMs' command lines> [seconds]

It prints one JSON object on a line, summed over every process whose command
line holds the text: how long its vCPU threads and its other threads ran,
how long they waited for a CPU and how many times they were given one, as
the scheduler counts all three; the same of the vCPU threads beyond each
guest's first, apart, since a guest that starts a session on one processor
wakes the others only when it has them back; the same
threads' CPU time as the kernel samples it, apart as user (of which in the
guest) and system; the memory the processes hold resident, which is a plain
guest's memory and none of a TD's private pages; and what KVM counts for its
VM, such as exits by kind, page faults it resolved and pages it has mapped;
and how the host schedules them: the vCPU threads by scheduling class and by
how many CPUs each may run on, and how many VMMs have a core-scheduling
cookie of their own on every thread, so that no core's two threads run two
guests at once.
With them goes what the host has available and holds unevictable, where it
counts the private pages of TDs; all the CPU the host has given so far, by
the kernel's count at the root of its control groups, and what this program
has taken of it; and what the programs that work for the guests have run, by
kind: the kernel's own threads, the quoting service, the session daemon and
the launchers.
test/session/burst.sh takes it when a burst's last first command has
answered, and before the burst: the difference, by the sessions, is what a
start costs on a side.

With "quiet" for <when> it is the one before the burst, and waits for the
side's guests to be idle by these counters first. Idle is each image's own:
what a guest of it runs, and how often it leaves for its host, a second,
once it is left alone. That rate is read once a side: the guests are read
every second until their rate has settled, which is when the last SETTLE
seconds are no lower than nine tenths of the SETTLE before, in CPU and in
exits, and the rate is the middle guest's over those last seconds. It is
kept in the file $C8S_IDLE_RATES names, for the side's later bursts. A
side's guests are idle when, over the last QUIET seconds, none ran or left
more than MARGIN times what that rate comes to in as long. It prints the rate as it reads one, the last two
readings as "idle" and "before", and how long the guests took to come to
rest. Guests that are not idle after so many seconds, LIMIT unless it is
given some, fail it, and the failure names the busiest's process.

With "rate" for <when> it reads the idle rate of the guests there are, as
above, and prints it: a guest that has just settled is idle by its own rate.

It runs as root: KVM's counters are in debugfs.
"""
import ctypes
import glob
import json
import os
import sys
import time

# A guest counts as idle when, over the last QUIET seconds, its VMM's threads
# ran no more than MARGIN times what an idle guest of its image runs in as
# long, and it left for its host no more often than MARGIN times as such a
# guest does. An image's idle rate is read over SETTLE seconds, once they are
# no lower than nine tenths of the SETTLE before. A guest's single seconds
# are too uneven to hold to a rate: of 100 idle guests one ran over twice
# its rate in six seconds of seven, and over ten seconds none did. No rate
# is taken for less than FLOOR_US of CPU and FLOOR_EXITS exits a second: a
# guest that does nothing at all sets no bound of nothing.
MARGIN = 2
QUIET = 10
SETTLE = 10
FLOOR_US, FLOOR_EXITS = 50, 2
LIMIT = 180

# KVM's counters that are kept, of those it has for a VM: exits by kind, the
# page faults it took and resolved, the pages mapped now, by size, and how
# long halted vCPUs spun for a wakeup before they gave up their CPU.
COUNTERS = ("exits", "halt_exits", "halt_wakeup", "io_exits", "mmio_exits", "irq_exits", "hypercalls", "signal_exits",
            "pf_taken", "pf_fixed", "pages_4k", "pages_2m", "pages_1g", "preemption_reported",
            "halt_attempted_poll", "halt_successful_poll", "halt_poll_success_ns", "halt_poll_fail_ns", "halt_wait_ns")
TICK = os.sysconf("SC_CLK_TCK")
PAGE_KB = os.sysconf("SC_PAGE_SIZE") // 1024
# The scheduling classes by the number the kernel gives each.
CLASSES = {0: "SCHED_OTHER", 1: "SCHED_FIFO", 2: "SCHED_RR", 3: "SCHED_BATCH", 5: "SCHED_IDLE", 6: "SCHED_DEADLINE", 7: "SCHED_EXT"}
# prctl's request for a thread's core-scheduling cookie.
PR_SCHED_CORE, PR_SCHED_CORE_GET = 62, 0


def vcpu(name, guest):
    """Whether a thread is a vCPU's: one named as QEMU's or Firecracker's, or
    one that has run a guest, since QEMU names its threads only when asked."""
    return guest > 0 or name.startswith("CPU ") and name.endswith("/KVM") or name.startswith("fc_vcpu")


def numbered(name):
    """The number of the vCPU a thread's name says it is, or None where the
    name says none."""
    for prefix, suffix in (("CPU ", "/KVM"), ("fc_vcpu", "")):
        if name.startswith(prefix) and name.endswith(suffix):
            digits = name[len(prefix):len(name) - len(suffix)].strip()
            if digits.isdigit():
                return int(digits)
    return None


def schedstats():
    """Whether the kernel keeps its scheduler's statistics, the forced idle
    of core scheduling among them."""
    try:
        with open("/proc/sys/kernel/sched_schedstats") as f:
            return f.read().strip() == "1"
    except OSError:
        return False


def forced_idle(task):
    """The time, in nanoseconds, a core's other thread was kept idle while
    this thread ran, because nothing with its cookie was there to run: core
    scheduling charges it to the thread. Nothing where the kernel keeps no
    such count."""
    try:
        with open(task + "/sched") as f:
            for line in f:
                if line.startswith("core_forceidle_sum"):
                    # In milliseconds, to the nanosecond.
                    return int(float(line.split(":")[1]) * 1e6)
    except (OSError, ValueError, IndexError):
        pass
    return 0


def threads(pid, idle=False):
    """Each thread of a process: its name, what it ran and waited, with idle
    the idle it forced on its core's other thread, its id, and how many
    times it was given a CPU."""
    for task in glob.glob(f"/proc/{pid}/task/[0-9]*"):
        try:
            with open(task + "/stat") as f:
                name, fields = f.read().rsplit(")", 1)
            with open(task + "/schedstat") as f:
                ran, waited, runs = f.read().split()
        except (OSError, ValueError):
            continue
        fields = fields.split()
        # After the name: user and system time as the 12th and 13th, and the
        # time in a guest, which user time includes, as the 41st, in ticks.
        yield (name.split("(", 1)[1], int(ran), int(waited), int(fields[11]), int(fields[12]), int(fields[40]),
               forced_idle(task) if idle else 0, task.rsplit("/", 1)[1], int(runs))


def cookie(libc, tid):
    """A thread's core-scheduling cookie: 0 for none, and nothing where the
    kernel has no core scheduling or the thread is gone."""
    if libc is None:
        return None
    value = ctypes.c_ulonglong()
    if libc.prctl(PR_SCHED_CORE, PR_SCHED_CORE_GET, tid, 0, ctypes.addressof(value)) != 0:
        return None
    return value.value


def placed(pids):
    """How the host schedules the VMMs: their vCPU threads by class and by
    the CPUs each may run on, and the VMMs whose every thread has one cookie
    that no other VMM has."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    except (OSError, AttributeError):
        libc = None
    classes, cpus, cookies, known = {}, {}, {}, libc is not None
    for pid in pids:
        mine = set()
        for task in glob.glob(f"/proc/{pid}/task/[0-9]*"):
            tid = int(os.path.basename(task))
            try:
                with open(task + "/stat") as f:
                    name, fields = f.read().rsplit(")", 1)
                guest = int(fields.split()[40])
                if vcpu(name.split("(", 1)[1], guest):
                    kind = os.sched_getscheduler(tid) & ~0x40000000
                    kind = CLASSES.get(kind, str(kind))
                    classes[kind] = classes.get(kind, 0) + 1
                    count = str(len(os.sched_getaffinity(tid)))
                    cpus[count] = cpus.get(count, 0) + 1
            except (OSError, ValueError, IndexError):
                continue
            mine.add(cookie(libc, tid))
        cookies[pid] = mine
    if any(None in mine for mine in cookies.values()):
        known = False
    held = [next(iter(mine)) for mine in cookies.values() if len(mine) == 1 and next(iter(mine))]
    apart = sum(1 for c in held if held.count(c) == 1) if known else None
    return {"vcpu_classes": classes, "vcpu_cpus": cpus, "vmms_apart": apart}


def taken(side, when, burst, text):
    """One reading of the side's VMMs, and of each of them what it has run,
    in microseconds, how often it has left its guest, and what each of its
    threads has run: a VMM's threads come and go, and one that went takes
    its time out of the sum."""
    kinds = {kind: {"ran_us": 0, "waited_us": 0, "runs": 0, "user_us": 0, "guest_us": 0, "system_us": 0, "forced_idle_us": 0, "threads": 0} for kind in ("vcpu", "other")}
    # The vCPU threads beyond each guest's first.
    beyond = {"ran_us": 0, "waited_us": 0, "runs": 0, "threads": 0}
    counts_idle = schedstats()
    kvm = dict.fromkeys(COUNTERS, 0)
    vmms = resident_kb = 0
    each = {}
    groups = dict.fromkeys(GROUPS, 0)
    at, given = time.time_ns() // 1000, host_cpu()
    # This program is started with the text too, and so is what started it.
    own = started_by()
    for entry in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as f:
                line = f.read().replace(b"\0", b" ").decode(errors="replace")
        except OSError:
            continue
        if int(entry) in own:
            continue
        if text not in line:
            group = grouped(entry, line)
            if group:
                groups[group] += sum(ran for _, ran, *_ in threads(entry)) // 1000
            continue
        vmms += 1
        mine = [0, 0, {}]
        try:
            with open(f"/proc/{entry}/statm") as f:
                resident_kb += int(f.read().split()[1]) * PAGE_KB
        except (OSError, ValueError, IndexError):
            pass
        vcpus = []
        for name, ran, waited, user, system, guest, idle, tid, runs in threads(entry, counts_idle):
            is_vcpu = vcpu(name, guest)
            kind = kinds["vcpu" if is_vcpu else "other"]
            if is_vcpu:
                vcpus.append((numbered(name), int(tid), ran, waited, runs))
            kind["threads"] += 1
            mine[0] += ran // 1000
            mine[2][tid] = ran // 1000
            kind["ran_us"] += ran // 1000
            kind["waited_us"] += waited // 1000
            kind["runs"] += runs
            kind["forced_idle_us"] += idle // 1000
            kind["user_us"] += user * 1000000 // TICK
            kind["guest_us"] += guest * 1000000 // TICK
            kind["system_us"] += system * 1000000 // TICK
        # A guest's first vCPU is the one its VMM names 0, and where the VMM
        # names none, the one whose thread it started first.
        order = (lambda v: v[0]) if all(v[0] is not None for v in vcpus) else (lambda v: v[1])
        for _, _, ran, waited, runs in sorted(vcpus, key=order)[1:]:
            beyond["threads"] += 1
            beyond["ran_us"] += ran // 1000
            beyond["waited_us"] += waited // 1000
            beyond["runs"] += runs
        for vm in glob.glob(f"/sys/kernel/debug/kvm/{entry}-*"):
            for counter in COUNTERS:
                try:
                    with open(f"{vm}/{counter}") as f:
                        count = int(f.read())
                except (OSError, ValueError):
                    continue
                kvm[counter] += count
                if counter == "exits":
                    mine[1] += count
        each[entry] = mine
    return {"kind": "vmm-stat", "side": side, "when": when, "round": burst, "vmms": vmms, **kinds, "vcpu_beyond_first": beyond, "kvm": kvm, "schedstats": counts_idle,
            "resident_kb": resident_kb, **host_memory(), "t_us": at, "host_cpu_us": given,
            "own_cpu_us": time.process_time_ns() // 1000, "groups_ran_us": groups}, each


# The kinds of program that work for a side's guests, beside their VMMs.
GROUPS = ("kernel", "quoting", "daemon", "launchers")


def grouped(pid, line):
    """The kind of a process that is no VMM of the side, or nothing."""
    if not line:
        # A thread of the kernel's has no command line, and kthreadd started it.
        try:
            with open(f"/proc/{pid}/stat") as f:
                parent = f.read().rsplit(")", 1)[1].split()[1]
        except (OSError, IndexError):
            return None
        return "kernel" if parent == "2" or pid == "2" else None
    program = os.path.basename(line.split(" ", 1)[0])
    if program in ("qgs", "aesm_service"):
        return "quoting"
    if " session-daemon run" in line:
        return "daemon"
    if " session-launcher run" in line:
        return "launchers"
    return None


def host_cpu():
    """All the CPU the host has given so far, in us, or nothing where the
    kernel does not say."""
    try:
        with open("/sys/fs/cgroup/cpu.stat") as f:
            for line in f:
                name, _, value = line.partition(" ")
                if name == "usage_usec":
                    return int(value)
    except (OSError, ValueError):
        pass
    return None


def started_by():
    """This process and each one above it, up to the first of the system."""
    found, pid = set(), os.getpid()
    while pid > 1 and pid not in found:
        found.add(pid)
        try:
            with open(f"/proc/{pid}/stat") as f:
                pid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    return found


def named(pid):
    """A process as a failure names it: its id and the start of its command line."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f"process {pid}: " + f.read(160).replace(b"\0", b" ").decode(errors="replace").strip()
    except OSError:
        return f"process {pid}, gone since"


def host_memory():
    """What the host has available and what it holds unevictable, in kB."""
    found = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                name, _, rest = line.partition(":")
                if name in ("MemAvailable", "Unevictable"):
                    found["host_" + name.lower() + "_kb"] = int(rest.split()[0])
    except (OSError, ValueError, IndexError):
        pass
    return found


def spent(before, now):
    """What a VMM ran, in microseconds, and how often it left its guest
    between two readings of it: by its threads, of which the ones that went
    in between count for nothing."""
    return sum(max(0, ran - before[2].get(tid, 0)) for tid, ran in now[2].items()), now[1] - before[1]


def settled(side, burst, text, limit, began):
    """Read the side's guests every second until their rate has settled, and
    return that rate, an image's idle rate a guest, with the last reading."""
    seconds, was = [], taken(side, "idle", burst, text)
    while True:
        time.sleep(1)
        now = taken(side, "idle", burst, text)
        if was[1].keys() != now[1].keys():
            # A guest that came or went: the reading begins again.
            seconds = []
        else:
            seconds.append({vmm: spent(was[1][vmm], now[1][vmm]) for vmm in now[1]})
        was = now
        if len(seconds) >= 2 * SETTLE and now[1]:
            earlier, last = seconds[-2 * SETTLE:-SETTLE], seconds[-SETTLE:]
            total = lambda span, i: sum(second[vmm][i] for second in span for vmm in second)
            if all(total(last, i) >= 0.9 * total(earlier, i) for i in (0, 1)):
                rates = [sorted(sum(second[vmm][i] for second in last) / SETTLE for vmm in now[1]) for i in (0, 1)]
                middle = lambda sorted_rates: sorted_rates[len(sorted_rates) // 2]
                return {"kind": "vmm-idle-rate", "side": side, "round": burst, "vmms": len(now[1]),
                        "cpu_us_s": round(max(middle(rates[0]), FLOOR_US), 1), "exits_s": round(max(middle(rates[1]), FLOOR_EXITS), 2),
                        "most_cpu_us_s": round(rates[0][-1], 1), "most_exits_s": round(rates[1][-1], 2),
                        "settled_s": round(time.monotonic() - began, 1), "over_s": SETTLE, "margin": MARGIN}, now
        if time.monotonic() - began > limit:
            sys.exit(f"the {side} side's guests had not settled after {limit} s: their rate was still falling")


def main():
    side, when, burst, text = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    limit = int(sys.argv[5]) if len(sys.argv) > 5 else LIMIT
    if when not in ("quiet", "rate"):
        now, now_each = taken(side, when, burst, text)
        print(json.dumps(dict(now, placed=placed(now_each))))
        return
    began = time.monotonic()
    if when == "rate":
        rate, _ = settled(side, burst, text, limit, began)
        print(json.dumps(rate))
        return
    # The side's idle rate: the run's file has it from an earlier burst, or
    # it is read now and kept there.
    kept, rates = os.environ.get("C8S_IDLE_RATES"), {}
    if kept and os.path.exists(kept):
        with open(kept) as f:
            rates = json.load(f)
    was, was_each = taken(side, "idle", burst, text)
    if side not in rates and was_each:
        rate, (was, was_each) = settled(side, burst, text, limit, began)
        print(json.dumps(rate))
        rates[side] = {"cpu_us_s": rate["cpu_us_s"], "exits_s": rate["exits_s"]}
        if kept:
            with open(kept + ".new", "w") as f:
                json.dump(rates, f)
            os.replace(kept + ".new", kept)
    # What a guest may run and how often it may leave over QUIET seconds.
    bound = [MARGIN * QUIET * rates[side]["cpu_us_s"], MARGIN * QUIET * rates[side]["exits_s"]] if side in rates else [0, 0]
    seconds = []
    while True:
        time.sleep(1)
        now, now_each = taken(side, "before", burst, text)
        if was_each.keys() != now_each.keys():
            # A guest that came or went in the second was not idle through it.
            seconds = []
        else:
            seconds = (seconds + [{vmm: spent(was_each[vmm], now_each[vmm]) for vmm in now_each}])[-QUIET:]
        busiest, who = [0, 0], "one that came or went in the second"
        if seconds:
            over = {vmm: [sum(second[vmm][i] for second in seconds) for i in (0, 1)] for vmm in now_each}
            busiest = [max((o[i] for o in over.values()), default=0) for i in (0, 1)]
            who = named(max(over, key=lambda vmm: over[vmm][0])) if over else ""
        waited = time.monotonic() - began
        # A side with no guest yet has none to wait for.
        if seconds and (not now_each or len(seconds) == QUIET and busiest[0] <= bound[0] and busiest[1] <= bound[1]):
            break
        if waited > limit:
            sys.exit(f"the {side} side's guests were not idle after {limit} s: over the last {len(seconds)} s one's VMM ran {busiest[0] / 1000:.2f} ms ({who}) and one left for its host {busiest[1]} times, "
                     f"where an idle guest of theirs may run {bound[0] / 1000:.2f} ms and leave {bound[1]:.0f} times in {QUIET} s")
        was, was_each = dict(now, when="idle"), now_each
    print(json.dumps(was))
    # How the guests are placed is read once they are idle: after the reading
    # the burst's cost is counted from.
    print(json.dumps(dict(now, placed=placed(now_each))))
    print(json.dumps({"kind": "vmm-quiet", "side": side, "round": burst, "vmms": now["vmms"], "waited_s": round(waited, 1), "over_s": len(seconds),
                      "busiest_ran_ms": round(busiest[0] / 1000, 3), "busiest_exits": busiest[1],
                      "may_run_ms": round(bound[0] / 1000, 3), "may_exit": round(bound[1], 1)}))


if __name__ == "__main__":
    main()
