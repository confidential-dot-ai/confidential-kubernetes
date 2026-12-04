#!/usr/bin/env bash
# chart-attestation-api-digest.sh reads and rewrites the one pinnedDigest line
# of a components.yaml copy; the production file is read, never written.
set -euo pipefail

test_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(cd "$test_dir/../../.." && pwd)
script="$repo_dir/.github/scripts/chart-attestation-api-digest.sh"
pins="$repo_dir/charts/lib/files/components.yaml"
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
tests=0

fail() { echo "FAIL: $*" >&2; exit 1; }
expect_failure() {
  if "$@" >"$fixture/unexpected.stdout" 2>"$fixture/unexpected.stderr"; then
    fail "command unexpectedly succeeded: $*"
  fi
}

# The production chart holds exactly one digest, and it is the manifest's.
got=$(bash "$script" get)
pinned=$(jq -er '.builds["node-image"].attestation_api_digest' "$repo_dir/.github/build-pins.json")
[[ "$got" == "$pinned" ]] || fail "chart pinnedDigest $got != manifest attestation_api_digest $pinned"
tests=$((tests + 1))

# set rewrites that one line and nothing else.
copy="$fixture/components.yaml"
cp "$pins" "$copy"
new=sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
bash "$script" set "$new" "$copy"
[[ "$(bash "$script" get "$copy")" == "$new" ]] || fail "set did not take"
[[ "$(diff "$pins" "$copy" | grep -c '^[<>]')" -eq 2 ]] || fail "set changed more than the pinnedDigest line"
bash "$script" set "$new" "$copy"
[[ "$(bash "$script" get "$copy")" == "$new" ]] || fail "set is not idempotent"
tests=$((tests + 1))

# A malformed digest never reaches the file.
cp "$pins" "$copy"
for bad in 8d983edc sha256:8d983edc "${new#sha256:}" "sha512:${new#sha256:}" "${new^^}"; do
  expect_failure bash "$script" set "$bad" "$copy"
done
cmp -s "$pins" "$copy" || fail "a rejected digest changed the file"
tests=$((tests + 1))

# Zero or two pinnedDigest lines is an error for both verbs.
grep -v 'pinnedDigest: sha256:' "$pins" >"$copy"
expect_failure bash "$script" get "$copy"
expect_failure bash "$script" set "$new" "$copy"
{ cat "$pins"; grep 'pinnedDigest: sha256:' "$pins"; } >"$copy"
expect_failure bash "$script" get "$copy"
expect_failure bash "$script" set "$new" "$copy"
tests=$((tests + 1))

# The Kata image's attester stage is the same pin, read and written the same way.
dockerfile="$repo_dir/cmd/ta-kata/Dockerfile"
[[ "$(bash "$script" get "$dockerfile")" == "$pinned" ]] || fail "cmd/ta-kata/Dockerfile attester digest != manifest attestation_api_digest $pinned"
cp "$dockerfile" "$fixture/Dockerfile"
bash "$script" set "$new" "$fixture/Dockerfile"
[[ "$(bash "$script" get "$fixture/Dockerfile")" == "$new" ]] || fail "set did not take in the Dockerfile"
[[ "$(diff "$dockerfile" "$fixture/Dockerfile" | grep -c '^[<>]')" -eq 2 ]] || fail "set changed more than the attester line"
grep -qF "attestation-api@$new AS attester" "$fixture/Dockerfile" || fail "set dropped the stage name"
# Each file has its own shape: an unnamed stage is not the attester stage, and
# a chart scalar carries nothing after the digest.
sed 's/ AS attester$//' "$dockerfile" >"$fixture/Dockerfile"
expect_failure bash "$script" get "$fixture/Dockerfile"
expect_failure bash "$script" set "$new" "$fixture/Dockerfile"
sed -E 's/^([[:space:]]*pinnedDigest: sha256:[0-9a-f]{64})$/\1 AS attester/' "$pins" >"$copy"
expect_failure bash "$script" get "$copy"
expect_failure bash "$script" set "$new" "$copy"
tests=$((tests + 1))

# Without a file, set writes both copies, as a hand bump needs.
tree="$fixture/tree"
mkdir -p "$tree/.github/scripts" "$tree/charts/lib/files" "$tree/cmd/ta-kata"
cp "$script" "$tree/.github/scripts/"
cp "$pins" "$tree/charts/lib/files/components.yaml"
cp "$dockerfile" "$tree/cmd/ta-kata/Dockerfile"
bash "$tree/.github/scripts/chart-attestation-api-digest.sh" set "$new"
for f in charts/lib/files/components.yaml cmd/ta-kata/Dockerfile; do
  [[ "$(bash "$script" get "$tree/$f")" == "$new" ]] || fail "set without a file left $f behind"
done
tests=$((tests + 1))

echo "chart-attestation-api-digest: $tests tests passed"
