#!/bin/bash
# Unit test for kernel-log.jq, the selection kernel-log-export.service writes
# for the node log agent: warnings and worse, and the GPU driver's lines at
# any priority, as {time, priority, msg}. Feeds journal JSON records (the
# shape of `journalctl --output=json`) to the real filter. Needs only jq.
set -u

TESTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$TESTS_DIR/lib.sh"
FILTER=$TESTS_DIR/../worker/mkosi.extra/usr/lib/c8s/worker/kernel-log.jq
[[ -f "$FILTER" ]] || { echo "filter not found: $FILTER"; exit 2; }

# pick PRIORITY LINE — the filter's output for one kernel line, split as
# journald splits it: a leading "IDENT: " is the syslog identifier.
pick() {
    jq -nc --arg p "$1" --arg l "$2" \
        '($l | capture("^(?<id>[^ :]+): (?<m>.*)$") // {m: $l}) as $s
         | {PRIORITY: $p, MESSAGE: $s.m, __REALTIME_TIMESTAMP: "1766781970123456", _TRANSPORT: "kernel"}
         + (if $s.id then {SYSLOG_IDENTIFIER: $s.id} else {} end)' \
        | jq -c -f "$FILTER"
}
kept() { [[ -n "$(pick "$1" "$2")" ]]; }

CASE=gpu
ok "an Xid at error is kept" kept 3 'NVRM: Xid (PCI:0000:1b:00): 79, pid=1234, name=python3, GPU has fallen off the bus.'
ok "an Xid at info is kept" kept 6 'NVRM: Xid (PCI:0000:1b:00): 13, Graphics Exception'
ok "any NVRM line at info is kept" kept 6 'NVRM: GPU at PCI:0000:1b:00: GPU-0'
ok "an SXid is kept" kept 6 'nvidia-nvswitch0: SXid (PCI:0000:05:00.0): 12028, Non-fatal, Link 32'
ok "the driver's load line is kept" kept 5 'NVRM: loading NVIDIA UNIX Open Kernel Module for x86_64  595.71.05'
ok "an NVLink line is kept" kept 6 'nvidia 0000:1b:00.0: NVLink link 3 down'
# Unsplit, as journald stores a line without an identifier prefix it accepts.
unsplit() { jq -nc --arg m "$1" '{PRIORITY: "6", SYSLOG_IDENTIFIER: "kernel", MESSAGE: $m, __REALTIME_TIMESTAMP: "1"}' | jq -r -f "$FILTER" | jq -r .msg; }
ok "an unsplit Xid line is kept whole" test "$(unsplit 'NVRM: Xid (PCI:0000:1b:00): 13')" = 'NVRM: Xid (PCI:0000:1b:00): 13'
ok "an unsplit SXid line is kept whole" test "$(unsplit 'nvidia-nvswitch0: SXid (PCI:0000:05:00.0): 12028')" = 'nvidia-nvswitch0: SXid (PCI:0000:05:00.0): 12028'

CASE=priority
ok "a warning is kept" kept 4 'WARNING: CPU: 3 PID: 1 at mm/page_alloc.c:4000'
ok "an error is kept" kept 3 'EXT4-fs error (device dm-0): bad block'
ok "a notice is dropped" not kept 5 'random: crng init done'
ok "a plain kernel line has no prefix" test "$(jq -nc '{PRIORITY: "4", MESSAGE: "x", SYSLOG_IDENTIFIER: "kernel", __REALTIME_TIMESTAMP: "1"}' | jq -r -f "$FILTER" | jq -r .msg)" = x
ok "an info line is dropped" not kept 6 'eth0: link up'
ok "a record without a priority is an info line" test -z "$(jq -nc '{MESSAGE: "eth0: link up", __REALTIME_TIMESTAMP: "1"}' | jq -c -f "$FILTER")"

CASE=shape
want='{"time":1766781970,"priority":3,"msg":"NVRM: Xid (PCI:0000:1b:00): 79"}'
ok "a kept line is time, priority and msg, with its NVRM prefix" test "$(pick 3 'NVRM: Xid (PCI:0000:1b:00): 79')" = "$want"
long=$(printf 'x%.0s' $(seq 1 2000))
ok "msg is cut to 1024 characters" test "$(pick 3 "$long" | jq -r '.msg | length')" = 1024
ok "a message stored as bytes is skipped" test -z "$(jq -nc '{PRIORITY: "3", MESSAGE: [78, 86, 255], __REALTIME_TIMESTAMP: "1"}' | jq -c -f "$FILTER")"

summarize "kernel-log.jq"
