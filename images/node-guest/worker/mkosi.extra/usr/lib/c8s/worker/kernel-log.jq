# The kernel lines kernel-log-export.service writes, one JSON object per line:
# every line of priority warning (4) or worse, and the GPU driver's lines
# (NVRM, Xid and SXid, nvidia, "GPU has fallen off", NVLink, any case) at any
# priority.
# journald takes a leading "NVRM: " as the line's syslog identifier (and
# names every other kernel line "kernel"), so msg puts it back and reads as
# dmesg does. time is the journal's receive time in
# whole seconds; msg is cut to 1024 characters. A message that is not text
# (the journal stores invalid UTF-8 as bytes) is skipped.
select(.MESSAGE | type == "string")
| (if (.SYSLOG_IDENTIFIER | type) == "string" and .SYSLOG_IDENTIFIER != "kernel" then "\(.SYSLOG_IDENTIFIER): \(.MESSAGE)" else .MESSAGE end) as $line
| ((.PRIORITY // "6") | tonumber) as $priority
| select($priority <= 4 or ($line | test("NVRM|Xid|nvidia|GPU has fallen off|NVLink"; "i")))
| {time: (.__REALTIME_TIMESTAMP | tonumber / 1000000 | floor), priority: $priority, msg: $line[:1024]}
