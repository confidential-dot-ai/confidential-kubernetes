#!/usr/bin/env python3
"""exit_census.py begin|end <directory>, or show <starts> <directory>...

For a trial: counts what the host's KVM did for its guests over one burst,
by kind: why each vCPU left its guest, which MSR, hypercall, CPUID leaf, port
or address a guest asked for, and which interrupt vector reached a guest.
The kernel keeps the counts itself, in histograms on its own trace events,
so nothing is read while the burst runs. Every guest on the host is counted:
the Method allows no other VM beside a run.

  begin <directory>   start counting (as root)
  end <directory>     stop, and write each event's counts to <directory>
  show <starts> <directory>...
                      print the counts of all the directories together,
                      largest first, a start when starts is not 0
"""
import os
import re
import sys

TRACING = "/sys/kernel/tracing"
INSTANCE = os.path.join(TRACING, "instances", "c8s-census")

# An event of the kvm group, and the fields its counts are kept by. A field
# the running kernel's event does not have is left out, and an event with
# none of them is not counted.
EVENTS = [
    ("kvm_exit", ["isa", "exit_reason"]),
    ("kvm_msr", ["write", "ecx"]),
    ("kvm_hypercall", ["nr"]),
    ("kvm_cpuid", ["function"]),
    ("kvm_pio", ["rw", "port"]),
    ("kvm_mmio", ["type", "gpa"]),
    ("kvm_fast_mmio", ["gpa"]),
    ("kvm_apic_accept_irq", ["vec"]),
    ("kvm_apic_ipi", ["icr_low"]),
    ("kvm_vcpu_wakeup", ["waited"]),
]

# Why a vCPU left a guest, as Intel numbers the reasons.
REASONS = {
    0: "exception or NMI", 1: "external interrupt", 7: "interrupt window", 10: "CPUID", 12: "HLT", 18: "VMCALL",
    28: "CR access", 30: "I/O", 31: "MSR read", 32: "MSR write", 48: "EPT violation", 49: "EPT misconfiguration",
    52: "preemption timer", 54: "WBINVD", 55: "XSETBV", 74: "bus lock", 75: "notify", 77: "TDCALL",
}
MSRS = {
    0x6E0: "TSC deadline", 0x830: "x2APIC ICR", 0x80B: "x2APIC EOI", 0x83F: "x2APIC self IPI", 0x808: "x2APIC TPR",
    0x832: "x2APIC LVT timer", 0x1B: "APIC base", 0x4B564D01: "KVM system time", 0x4B564D04: "KVM PV EOI",
    0x4B564D03: "KVM steal time", 0x4B564D02: "KVM async PF", 0x4B564D05: "KVM poll control", 0x10: "TSC",
    0xC0000080: "EFER", 0xC0000100: "FS base", 0xC0000101: "GS base", 0xC0000102: "kernel GS base",
}
HYPERCALLS = {1: "VAPIC poll IRQ", 5: "kick CPU", 9: "clock pairing", 10: "send IPI", 11: "sched yield", 12: "map GPA range"}


def fields_of(event):
    with open(os.path.join(INSTANCE, "events", "kvm", event, "format")) as f:
        return set(re.findall(r"field:[^;]*?\b(\w+);", f.read()))


def triggers():
    for event, keys in EVENTS:
        base = os.path.join(INSTANCE, "events", "kvm", event)
        if not os.path.isdir(base):
            continue
        have = fields_of(event)
        keys = [k for k in keys if k in have]
        if keys:
            yield event, base, "hist:keys=" + ",".join(keys) + ":size=8192"


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def begin(directory):
    os.makedirs(directory, exist_ok=True)
    if os.path.isdir(INSTANCE):
        end(None)
    os.mkdir(INSTANCE)
    # The histograms are kept outside the instance's own buffers.
    write(os.path.join(INSTANCE, "buffer_size_kb"), "1")
    for _, base, trigger in triggers():
        write(os.path.join(base, "trigger"), trigger)


def end(directory):
    if not os.path.isdir(INSTANCE):
        return
    for event, base, trigger in triggers():
        try:
            with open(os.path.join(base, "hist")) as f:
                counts = f.read()
        except OSError:
            counts = ""
        try:
            write(os.path.join(base, "trigger"), "!" + trigger)
        except OSError:
            pass
        if directory and counts:
            write(os.path.join(directory, event + ".hist"), counts)
    os.rmdir(INSTANCE)


def counted(path):
    """Each line of a histogram as its keys and its count."""
    with open(path) as f:
        for line in f:
            m = re.match(r"\{(.*)\}\s+hitcount:\s+(\d+)", line.strip())
            if not m:
                continue
            keys = {}
            for part in m.group(1).split(","):
                name, _, value = part.strip().partition(":")
                keys[name.strip()] = int(value.strip().split()[0], 0)
            yield keys, int(m.group(2))


def named(event, keys):
    if event == "kvm_exit":
        reason = keys.get("exit_reason", 0) & 0xFFFF
        return REASONS.get(reason, "reason %d" % reason)
    if event == "kvm_msr":
        msr = keys.get("ecx", 0)
        return ("write " if keys.get("write") else "read ") + MSRS.get(msr, "MSR %#x" % msr)
    if event == "kvm_hypercall":
        return HYPERCALLS.get(keys.get("nr", 0), "hypercall %d" % keys.get("nr", 0))
    if event == "kvm_cpuid":
        return "leaf %#x" % keys.get("function", 0)
    if event == "kvm_pio":
        return ("out " if keys.get("rw") else "in ") + "port %#x" % keys.get("port", 0)
    if event in ("kvm_mmio", "kvm_fast_mmio"):
        kind = {0: "unsatisfied read ", 1: "read ", 2: "write "}.get(keys.get("type", -1), "")
        return kind + "%#x" % keys.get("gpa", 0)
    if event == "kvm_apic_accept_irq":
        return "vector %#x" % keys.get("vec", 0)
    if event == "kvm_apic_ipi":
        low = keys.get("icr_low", 0)
        return "vector %#x, mode %d, shorthand %d" % (low & 0xFF, (low >> 8) & 7, (low >> 18) & 3)
    if event == "kvm_vcpu_wakeup":
        return "after a block" if keys.get("waited") else "while it polled"
    return str(keys)


def show(starts, directories):
    per = (lambda n: "%9.1f a start" % (n / starts)) if starts else (lambda n: "%9d" % n)
    for event, _ in EVENTS:
        totals = {}
        for directory in directories:
            path = os.path.join(directory, event + ".hist")
            if not os.path.exists(path):
                continue
            for keys, n in counted(path):
                name = named(event, keys)
                totals[name] = totals.get(name, 0) + n
        if not totals:
            continue
        print("%s: %s" % (event, per(sum(totals.values()))))
        for name, n in sorted(totals.items(), key=lambda kv: -kv[1])[:12]:
            print("  %-44s %s" % (name, per(n)))


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("begin", "end", "show"):
        sys.exit(__doc__)
    if sys.argv[1] == "begin":
        begin(sys.argv[2])
    elif sys.argv[1] == "end":
        end(sys.argv[2])
    else:
        show(int(sys.argv[2]), sys.argv[3:])


if __name__ == "__main__":
    main()
