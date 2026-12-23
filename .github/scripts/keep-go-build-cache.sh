#!/usr/bin/env bash
# keep-go-build-cache.sh <dir>: keep the go command from trimming the build
# cache in <dir> during this job. The go command deletes the entries no build
# used for five days, at most once a day by the time in trim.txt. A cache
# restored from one saved more than five days ago is all such entries, so the
# first go command to finish deletes what it did not use itself, and the
# builds after it, or beside it, compile again. For a cache the job does not
# save: a saved one would never be trimmed. A <dir> that is not there, as
# after a cache miss, is left alone.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 <go build cache directory>" >&2; exit 2; }
[ -d "$1" ] || exit 0
date +%s > "$1/trim.txt"
