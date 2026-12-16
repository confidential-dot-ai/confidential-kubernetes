#!/usr/bin/env bash
# calculate-release-version.sh against a scratch repository whose changelog
# and tags the test writes.

set -euo pipefail

test_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script="$test_dir/../calculate-release-version.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

tests=0
pass() { tests=$((tests + 1)); }
fail() {
  echo "FAIL: $*" >&2
  exit 1
}

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
repo="$work/repo"
git init -q -b main "$repo"
cd "$repo"

# commit [VERSION...]: a commit whose changelog releases the given versions,
# newest first. Prints its SHA.
commit() {
  local version
  {
    printf '%s\n' '# Changelog' '' '## [Unreleased]' '' '### Added' "- Entry $(git rev-list --all --count)." ''
    for version in "$@"; do printf '%s\n' "## [$version] - 2026-01-02" '' '### Fixed' '- A fix.' ''; done
  } >CHANGELOG.md
  git add CHANGELOG.md
  git commit -q -m change
  git rev-parse HEAD
}

# decide BEFORE TARGET: run the script for a push of BEFORE..TARGET.
decide() {
  git checkout -q --detach "$2"
  : >"$work/output"
  BEFORE_SHA=$1 TARGET_SHA=$2 GITHUB_OUTPUT="$work/output" bash "$script" >"$work/stdout" 2>&1
}
expect_output() {
  local want
  want=$(printf '%s\n' "$@")
  [ "$(cat "$work/output")" = "$want" ] || fail "want: $* got: $(tr '\n' ' ' <"$work/output") ($(cat "$work/stdout"))"
  pass
}
expect_refusal() {
  local message=$1
  shift
  if decide "$@"; then fail "accepted: $*"; fi
  grep -F -- "$message" "$work/stdout" | grep -q '^::error::' || fail "want '$message', got: $(cat "$work/stdout")"
  [ ! -s "$work/output" ] || fail "a refusal wrote outputs: $(cat "$work/output")"
  pass
}

# No changelog, then one with nothing released: no release.
git commit -q --allow-empty -m root
root=$(git rev-parse HEAD)
decide "$root" "$root"
expect_output publish=false
unreleased=$(commit)
decide "$root" "$unreleased"
expect_output publish=false

# The push that adds a section releases it, the first release included.
first=$(commit 0.5.0)
decide "$unreleased" "$first"
expect_output publish=true tag=v0.5.0 update-latest=true update-series=true version=0.5.0

# A later push finds the section without its tag: it warns and releases nothing.
later=$(commit 0.5.0)
decide "$first" "$later"
expect_output publish=false
grep -q '^::warning::CHANGELOG.md names v0.5.0, which has no tag' "$work/stdout" || fail "no warning for a missing tag"
pass

# Once tagged, a re-run of the releasing push repairs it and later pushes do nothing.
git tag v0.5.0 "$first"
decide "$unreleased" "$first"
expect_output publish=true tag=v0.5.0 update-latest=true update-series=true version=0.5.0
decide "$first" "$later"
expect_output publish=false
grep -q '^nothing to release since v0.5.0$' "$work/stdout" || fail "an old release was not left alone"
pass

# A push of several commits releases its head.
git commit -q --allow-empty -m other
commit 0.5.1 0.5.0 >/dev/null
git commit -q --allow-empty -m follower
head=$(git rev-parse HEAD)
decide "$later" "$head"
expect_output publish=true tag=v0.5.1 update-latest=true update-series=true version=0.5.1
git tag -a -m release v0.5.1 "$head"
decide "$later" "$head"
expect_output publish=true tag=v0.5.1 update-latest=true update-series=true version=0.5.1

# A repair of an older release moves neither alias back.
minor=$(commit 0.6.0 0.5.1 0.5.0)
git tag v0.6.0 "$minor"
git tag v0.5.2 "$minor~1"
decide "$later" "$head"
expect_output publish=true tag=v0.5.1 update-latest=false update-series=false version=0.5.1
git tag -d v0.5.2 >/dev/null

# A new section must be newer than every release and stay on the v0 line.
git checkout -q --detach "$minor"
stale=$(commit 0.5.9 0.6.0 0.5.1 0.5.0)
expect_refusal "v0.5.9 is not newer than v0.6.0" "$minor" "$stale"
git reset -q --hard "$minor"
graduated=$(commit 1.0.0 0.6.0 0.5.1 0.5.0)
expect_refusal "v1.0.0 leaves the v0 release line" "$minor" "$graduated"
git reset -q --hard "$minor"

# Nor may its version already be a tag on another commit.
taken=$(commit 0.6.1 0.6.0 0.5.1 0.5.0)
git tag v0.6.1 "$minor"
expect_refusal "v0.6.1 already names another commit" "$minor" "$taken"
git tag -d v0.6.1 >/dev/null
git reset -q --hard "$minor"

# A prerelease tag is not a release to be newer than.
git tag v0.7.0-beta.1 "$minor"
next=$(commit 0.6.1 0.6.0 0.5.1 0.5.0)
decide "$minor" "$next"
expect_output publish=true tag=v0.6.1 update-latest=true update-series=true version=0.6.1

# A release does not skip over one that never published, and a push that
# removes an unpublished section does not release the one under it.
git tag -d v0.6.0 >/dev/null
expect_refusal "v0.6.1 follows v0.6.0, which has a changelog section and no tag" "$minor" "$next"
removed=$(commit 0.6.0 0.5.1 0.5.0)
decide "$next" "$removed"
expect_output publish=false
git tag v0.6.0 "$minor"
git checkout -q --detach "$next"

# The push range must be real.
expect_refusal "the commit main named before this push is unknown" 0000000000000000000000000000000000000000 "$next"
expect_refusal "is not an ancestor of" "$next" "$minor"
if BEFORE_SHA=$minor TARGET_SHA=$next GITHUB_OUTPUT="$work/output" bash "$script" >/dev/null 2>&1; then
  fail "decided for a commit that is not checked out"
fi
pass

echo "ok: $tests calculate-release-version tests"
