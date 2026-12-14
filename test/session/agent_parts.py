#!/usr/bin/env python3
"""agent_parts.py [--tick-ms N] <run directory | launcher log>...

Where a session agent's own CPU went over its binds, by part, and which of
it an agent that trusts its host would not spend. It reads the account each
agent of a debug image built with C8S_PROFILE_BIND=1 wrote to its console
once its bind's call had ended, out of the launchers' logs of a run of
burst.sh or hardware.sh (<run>/state/tds/*/launcher.log, read as root), and
needs the Go toolchain (go tool pprof).

The rule for the first two columns is one question: would an agent that
trusts its host do it? Its report, the extend and the quote's request,
opening what was sealed, the receipt, checking the bind and every
authorization that came through the host, holding each answer to the
disclosure schema, and TLS on the bind's connection are what it would not
do: the agent's part of what confidentiality costs a start. A third column
is what only a debug guest does: its log, the reading of what the bind cost
for that log, and the account itself. What a start costs outside the agent
(exits, bounce buffers, the TDX module's time) is no part of this: a
comparison with TDX off shows that.

How much: the kernel's own count of the agent's time is the size of it all.
The calls only a TD makes, the writes of the log and the beginning of the
profile are system calls, which a sampler counts once however long they
run, so they are given by the clocks of the threads that made them. The
rest is shared out by the profile, which takes a sample at each tick of the
guest's kernel that finds a thread of the agent running. A sample belongs
to the first part, in the order below, that its stack names. With the
tick's length (--tick-ms, 1 where the image's kernel is built with
CONFIG_HZ=1000), the samples also count the agent's time on their own, and
the script puts that beside the kernel's count.

Take the accounts from a run in which no vCPU waits for a processor. A
guest's kernel counts the time its host kept a vCPU waiting as the time of
the thread that vCPU was running, so under a burst that fills the host's
processors its count of the agent, and the threads' clocks, are larger than
what the agent ran.
"""
import base64
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

ACCOUNT = "the agent's own account of its bind"
CALL = "a bind's call ended"

GUARD, ANY, DEBUG = "guard", "any", "debug"
# The parts whose time their threads' clocks give: the profile's samples in
# them are left out of what it shares out.
TD_CALLS = "the calls only a TD makes"
LOG_WRITES = "the writes of its log"
BEGINNING = "beginning the profile"
CLOCKED = {
    TD_CALLS: (GUARD, [("its report", "report_cpu_us"), ("the quote's request", "quote_request_cpu_us"), ("the extend", "extend_cpu_us")]),
    LOG_WRITES: (DEBUG, [(LOG_WRITES, "log_write_cpu_us")]),
    BEGINNING: (DEBUG, [(BEGINNING, "profile_begin_cpu_us")]),
}
# A part, whose it is, and what a stack of it names.
PARTS = [
    ("the runtime's collector", ANY, r"runtime\.(gcBgMarkWorker|gcAssistAlloc|bgsweep|bgscavenge|gcDrain|gcStart|gcMarkDone|gcMarkTermination)"),
    (LOG_WRITES, DEBUG, r"profiledWriter"),
    (BEGINNING, DEBUG, r"\(\*BindProfile\)\.(begin|accepted|bind)\b"),
    ("reading what the bind cost, for its log", DEBUG, r"spentNow|ranOnEveryProcessor|costSince|\(\*bindTrace\)\.(ended|cost)|\(\*BindProfile\)\."),
    ("the wording of its log", DEBUG, r"log/slog\."),
    (TD_CALLS, GUARD, r"tdReport|quoteVsock|\(\*tdxTEE\)\.|linuxtsm\.|\(\*chain\)\.(advance|position)|runtimemeasure\."),
    ("opening what was sealed", GUARD, r"takeSealed|\(\*oneTime\)\.open|\(\*keyHelper\)\.(open|exchange)|crypto/hpke|mlkem"),
    ("the receipt", GUARD, r"NewBindReceipt|\(\*oneTime\)\.sign|\(\*keyHelper\)\.sign"),
    ("checking the bind and what came with it", GUARD, r"\(\*Agent\)\.acceptable|VerifyBind|ParseBind|holdToMembers|pkg/operatorauth\.|\(\*Bind\)\."),
    ("its answers, held to the disclosure schema", GUARD, r"pkg/session/disclosure\.|\(\*Agent\)\.say\b|writeDocument|\(\*Agent\)\.state\b"),
    ("TLS on the bind's connection", GUARD, r"crypto/tls\."),
    ("the checks before a sandbox", ANY, r"runChecks|ListenerGuard|RulesetWatch|localPorts|unconnectedPorts"),
    ("the credentials' files", ANY, r"putSealedCredential|credentialStore"),
    ("starting the sandbox", ANY, r"\(\*ImageRunner\)\.(Start|Prepare)|\(\*Agent\)\.admit\b"),
    ("the command", ANY, r"runSealedCommand|answerSealed|execService|\(\*ImageRunner\)\.|spawn|newProcessGroup|sandboxProcess|procgroup|os/exec\.|syscall\.forkExec|os\.StartProcess"),
    ("bringing the processors back", ANY, r"\(\*processors\)\.|internal/apart\."),
    ("HTTP and the request's decoding", ANY, r"net/http\.|decodeStrict|encoding/json"),
    ("the runtime's scheduler, timers and poller", ANY, r"runtime\."),
]
OTHER = "everything else"
TITLES = [(GUARD, "What an agent that trusts its host would not do:"), (ANY, "What any agent does:"), (DEBUG, "What only a debug guest does:")]


def logs(arguments):
    for argument in arguments:
        if os.path.isdir(argument):
            yield from sorted(glob.glob(os.path.join(argument, "state", "tds", "*", "launcher.log")))
        elif os.path.isfile(argument):
            yield argument
        else:
            sys.exit(argument + " is neither a run's directory nor a launcher's log")


def said(path, message):
    """The last line of a guest's log with the message, as its members."""
    found = None
    with open(path, "rb") as f:
        for line in f:
            text = line.decode(errors="replace")
            if '"msg":"%s"' % message not in text:
                continue
            start = text.find('{"time"')
            try:
                found = json.loads(text[start:text.rindex("}") + 1])
            except ValueError:
                pass
    return found


def samples(paths):
    """Each stack of the profiles with how many samples took it."""
    text = subprocess.run(["go", "tool", "pprof", "-traces", "-sample_index=samples"] + paths, check=True, capture_output=True, text=True).stdout
    for block in re.split(r"(?m)^-+\+-+$", text)[1:]:
        lines = [line for line in block.split("\n") if line.strip()]
        if not lines:
            continue
        m = re.match(r"\s*(\d+)\s+(.*)", lines[0])
        if m:
            yield int(m.group(1)), "\n".join([m.group(2).strip()] + [line.strip() for line in lines[1:]])


def main():
    arguments, tick = sys.argv[1:], 1.0
    if arguments[:1] == ["--tick-ms"] and len(arguments) > 1:
        tick, arguments = float(arguments[1]), arguments[2:]
    if not arguments:
        sys.exit(__doc__)
    accounts, calls = [], []
    for log in logs(arguments):
        account = said(log, ACCOUNT)
        if account and account.get("pprof"):
            accounts.append(account)
            call = said(log, CALL)
            if call:
                calls.append(call)
    if not accounts:
        sys.exit("no agent's account in " + ", ".join(arguments) + ": it is written by an image built with C8S_DEV=1 C8S_PROFILE_BIND=1")
    binds = len(accounts)
    count = {}
    with tempfile.TemporaryDirectory() as scratch:
        paths = []
        for i, account in enumerate(accounts):
            paths.append(os.path.join(scratch, "%d.pprof" % i))
            with open(paths[-1], "wb") as f:
                f.write(base64.b64decode(account["pprof"]))
        for n, stack in samples(paths):
            for name, _, pattern in PARTS:
                if re.search(pattern, stack):
                    break
            else:
                name = OTHER
            count[name] = count.get(name, 0) + n
    each = lambda key: sum(a.get(key, 0) for a in accounts) / 1000 / binds
    user, system = each("agent_user_us"), each("agent_system_us")
    kernel = user + system
    clocked = {part: sum(each(key) for _, key in members) for part, (_, members) in CLOCKED.items()}
    taken = sum(count.values())
    shared = taken - sum(count.get(part, 0) for part in CLOCKED)
    rest = kernel - sum(clocked.values())
    print(f"{binds} binds. An agent's own CPU from its bind's connection to the end of the bind's call, a bind:")
    print(f"  by the kernel's count {kernel:.2f} ms (by its tick, {user:.2f} of it the agent's own code and {system:.2f} the kernel's work for it)")
    print(f"  by their threads' clocks {sum(clocked.values()):.2f} ms of that: " + ", ".join(f"{part} {ms:.2f}" for part, ms in clocked.items()))
    print(f"  the profile took {taken} samples, {taken / binds:.2f} a bind: at a tick of {tick:g} ms that counts {taken / binds * tick:.2f} ms, "
          f"{sum(count.get(part, 0) for part in CLOCKED) / binds * tick:.2f} of it in what the clocks give")
    if calls:
        met = sum(1 for c in calls if c.get("collections"))
        print(f"  {met} of {len(calls)} binds met a collection in their agent")
    if shared <= 0 or rest <= 0:
        sys.exit("the profiles hold no sample outside what the clocks give: nothing to share out")
    print(f"The other {rest:.2f} ms are shared out as the profile's other {shared} samples fall.")
    together = {}
    for kind, title in TITLES:
        print(title)
        together[kind] = 0.0
        for part, (whose, members) in CLOCKED.items():
            if whose != kind:
                continue
            for label, key in members:
                print(f"  {label:46} {each(key):6.3f} ms  (its thread's clock)")
                together[kind] += each(key)
        for name, whose, _ in PARTS + [(OTHER, ANY, None)]:
            if whose != kind or name in CLOCKED or name not in count:
                continue
            ms = rest * count[name] / shared
            print(f"  {name:46} {ms:6.3f} ms  ({count[name]} samples)")
            together[kind] += ms
        print(f"  {'together':46} {together[kind]:6.3f} ms")
    locked = together[GUARD] + together[ANY]
    print(f"Of the {locked:.2f} ms a guest with no console spends too, {100 * together[GUARD] / locked:.0f}% is the agent's part of what confidentiality costs a start.")


if __name__ == "__main__":
    main()
