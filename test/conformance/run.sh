#!/usr/bin/env bash
# Run the conformance scenarios against one backend and write the Cucumber
# report the suite's judge reads. The judge runs this as its test command and
# owns the snapshot, the recording and the verdict; this script owns what only
# the harness can do: set the backend up, run the step definitions, tear the
# backend down. README.md beside this file states the contract.
#
# Env:
#   CONFORMANCE_BACKEND    the backend (backends/<name>.sh), plus what it requires
#   CONFORMANCE_FEATURES   the directory of .feature files to run
#   CONFORMANCE_REPORT     where to write the Cucumber JSON report
#   GODOG_TAGS             optional tag expression, e.g. @area:enforcement
#   CONFORMANCE_TIMEOUT    optional limit of the scenarios' run, setup and
#                          teardown apart: hours and minutes (120m)
#
# Exits with godog's status: non-zero when a step failed. Undefined and pending
# steps are the judge's backlog, not a failure.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${CONFORMANCE_BACKEND:?the backend under backends/}"
: "${CONFORMANCE_FEATURES:?the directory of .feature files}"
: "${CONFORMANCE_REPORT:?where to write the Cucumber JSON report}"

# Refused here, before setup writes to the cluster, not by go test after it.
timeout="${CONFORMANCE_TIMEOUT:-120m}"
[[ "$timeout" =~ ^([0-9]{1,3}h)?([0-9]{1,4}m)?$ && -n "$timeout" ]] ||
    { echo "conformance: CONFORMANCE_TIMEOUT is $timeout, not hours and minutes such as 120m or 5h" >&2; exit 2; }

be() { bash "$here/backends/$CONFORMANCE_BACKEND.sh" "$@"; }
trap 'be teardown >/dev/null 2>&1 || true' EXIT

mkdir -p "$(dirname "$CONFORMANCE_REPORT")"
report="$(cd "$(dirname "$CONFORMANCE_REPORT")" && pwd)/$(basename "$CONFORMANCE_REPORT")"
# TestFeatures reads the directory from the environment; it must survive the cd below.
CONFORMANCE_FEATURES="$(cd "$CONFORMANCE_FEATURES" && pwd)"
export CONFORMANCE_FEATURES CONFORMANCE_BACKEND

echo "conformance: $(be subject)" >&2
be setup
cd "$here/steps"
# A full run on kind takes about 76 minutes; a run that reaches the timeout
# writes no report at all, so the limit leaves room for the suite to grow. A
# backend that cannot ask a node what it applied waits out the node delay
# after every allowlist write and takes several times as long.
go test -count=1 -timeout "$timeout" . \
    --godog.format="progress,cucumber:$report" \
    ${GODOG_TAGS:+--godog.tags="$GODOG_TAGS"}
