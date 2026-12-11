#!/usr/bin/env bash
# prepare-release.sh against changelogs in a scratch directory, and against
# the repository's own CHANGELOG.md.

set -euo pipefail

test_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script="$test_dir/../prepare-release.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

tests=0
pass() { tests=$((tests + 1)); }
fail() {
  echo "FAIL: $*" >&2
  exit 1
}

repo=https://github.com/acme/widget
changelog="$work/CHANGELOG.md"

# seed: a changelog with one released version and the given unreleased lines.
seed() {
  {
    printf '%s\n' '# Changelog' '' 'Intro.' '' '## [Unreleased]' ''
    [ "$#" -eq 0 ] || printf '%s\n' "$@" ''
    printf '%s\n' '## [0.4.1] - 2026-01-02' '' '### Fixed' '- An old fix.' ''
    printf '%s\n' "[Unreleased]: $repo/compare/v0.4.1...HEAD" "[0.4.1]: $repo/compare/v0.4.0...v0.4.1"
  } >"$changelog"
}

# expect_refusal MESSAGE ARG...: the script fails with MESSAGE and leaves the
# changelog as it was.
expect_refusal() {
  local message=$1 before
  shift
  before=$(cat "$changelog" 2>/dev/null || true)
  if bash "$script" "$@" >"$work/out" 2>"$work/err"; then
    fail "accepted: $*"
  fi
  grep -Fq -- "$message" "$work/err" || fail "want '$message', got: $(cat "$work/err")"
  [ "$before" = "$(cat "$changelog" 2>/dev/null || true)" ] || fail "a refused roll changed the changelog: $*"
  pass
}

seed '### Added' '- A new flag.' '' '### Fixed' '- A new fix.'
bash "$script" 0.5.0 2026-02-03 0.4.1 "$changelog" >/dev/null
want=$(printf '%s\n' '# Changelog' '' 'Intro.' '' '## [Unreleased]' '' '## [0.5.0] - 2026-02-03' '' \
  '### Added' '- A new flag.' '' '### Fixed' '- A new fix.' '' \
  '## [0.4.1] - 2026-01-02' '' '### Fixed' '- An old fix.' '' \
  "[Unreleased]: $repo/compare/v0.5.0...HEAD" "[0.5.0]: $repo/compare/v0.4.1...v0.5.0" \
  "[0.4.1]: $repo/compare/v0.4.0...v0.4.1")
[ "$(cat "$changelog")" = "$want" ] || fail "unexpected roll: $(diff <(echo "$want") "$changelog")"
pass

# The first section of a changelog that has none.
printf '%s\n' '# Changelog' '' '## [Unreleased]' '' '### Added' '- A flag.' '' \
  "[Unreleased]: $repo/compare/v0.4.1...HEAD" >"$changelog"
bash "$script" 0.5.0 2026-02-03 0.4.1 "$changelog" >/dev/null
want=$(printf '%s\n' '# Changelog' '' '## [Unreleased]' '' '## [0.5.0] - 2026-02-03' '' '### Added' '- A flag.' '' \
  "[Unreleased]: $repo/compare/v0.5.0...HEAD" "[0.5.0]: $repo/compare/v0.4.1...v0.5.0")
[ "$(cat "$changelog")" = "$want" ] || fail "unexpected first roll: $(diff <(echo "$want") "$changelog")"
pass

seed '### Added' '- A new flag.' '' '### Fixed' '- A new fix.'
bash "$script" 0.5.0 2026-02-03 0.4.1 "$changelog" >/dev/null
# The rolled changelog has nothing unreleased, so a second release is refused.
expect_refusal "nothing under [Unreleased]" 0.6.0 2026-02-04 0.5.0 "$changelog"

# PREVIOUS comes from the newest tag, not from the compare link, which may
# name an older one.
seed '### Changed' '- A change.'
bash "$script" 0.4.3 2026-02-03 0.4.2 "$changelog" >/dev/null
grep -Fxq "[0.4.3]: $repo/compare/v0.4.2...v0.4.3" "$changelog" || fail "the release link does not start at PREVIOUS"
pass

# Only the version's own heading counts as its section.
seed '### Changed' '- A change.'
sed -i.bak 's/^## \[0.4.1\] - /## [0x4y1] - /' "$changelog"
bash "$script" 0.4.1 2026-02-03 0.4.0 "$changelog" >/dev/null
grep -q '^## \[0.4.1\] - 2026-02-03$' "$changelog" || fail "a look-alike heading blocked the roll"
pass

# Subsection headings alone are not entries.
seed '### Added' '' '### Fixed'
expect_refusal "nothing under [Unreleased]" 0.5.0 2026-02-03 0.4.1 "$changelog"

seed '### Changed' '- A change.'
expect_refusal "invalid version" v0.5.0 2026-02-03 0.4.1 "$changelog"
expect_refusal "invalid version" 0.5 2026-02-03 0.4.1 "$changelog"
expect_refusal "invalid version" 0.05.0 2026-02-03 0.4.1 "$changelog"
expect_refusal "invalid version" 0.5.0-beta.1 2026-02-03 0.4.1 "$changelog"
expect_refusal "invalid date" 0.5.0 03-02-2026 0.4.1 "$changelog"
expect_refusal "invalid previous version" 0.5.0 2026-02-03 v0.4.1 "$changelog"
expect_refusal "is not newer than" 0.4.1 2026-02-03 0.4.1 "$changelog"
expect_refusal "is not newer than" 0.4.0 2026-02-03 0.4.1 "$changelog"
expect_refusal "is not newer than" 0.9.0 2026-02-03 0.10.0 "$changelog"
expect_refusal "leaves the v0 release line" 1.0.0 2026-02-03 0.4.1 "$changelog"
expect_refusal "not found" 0.5.0 2026-02-03 0.4.1 "$work/missing.md"
# A version whose section exists is refused even when PREVIOUS is older.
expect_refusal "already has a [0.4.1] section" 0.4.1 2026-02-03 0.4.0 "$changelog"
# So is any release while a merged section has not been published.
expect_refusal "has a [0.4.1] section but the newest release is 0.4.0" 0.5.0 2026-02-03 0.4.0 "$changelog"

echo "[Unreleased]: $repo/tree/main" >>"$changelog"
expect_refusal "exactly one [Unreleased] compare link" 0.5.0 2026-02-03 0.4.1 "$changelog"
sed -i.bak '/^\[Unreleased\]: /d' "$changelog"
expect_refusal "exactly one [Unreleased] compare link" 0.5.0 2026-02-03 0.4.1 "$changelog"

# A section longer than a pipe buffer still counts as unreleased entries.
mapfile -t long < <(for i in $(seq 1 3000); do echo "- Entry number $i of a long release."; done)
seed '### Changed' "${long[@]}"
bash "$script" 0.5.0 2026-02-03 0.4.1 "$changelog" >/dev/null
[ "$(grep -c '^- Entry number' "$changelog")" = 3000 ] || fail "a long section lost entries"
pass

seed '### Changed' '- A change.'
sed -i.bak 's/^## \[Unreleased\]$/## Unreleased/' "$changelog"
expect_refusal "exactly one [Unreleased] section" 0.5.0 2026-02-03 0.4.1 "$changelog"

if bash "$script" 0.5.0 2026-02-03 >/dev/null 2>&1; then fail "accepted too few arguments"; fi
pass

# The repository's changelog keeps the shape the script rolls.
real="$test_dir/../../../CHANGELOG.md"
[ "$(grep -cx '## \[Unreleased\]' "$real")" = 1 ] || fail "CHANGELOG.md needs exactly one [Unreleased] section"
[ "$(grep -m1 '^## ' "$real")" = '## [Unreleased]' ] || fail "CHANGELOG.md's first section is not [Unreleased]"
[ "$(grep -c '^\[Unreleased\]: https://github.com/.*/compare/v[0-9.]*[.][.][.]HEAD$' "$real")" = 1 ] ||
  fail "CHANGELOG.md needs one [Unreleased] compare link"
# Every other section is one the release decision reads, newest first.
sections=$(grep '^## ' "$real" | grep -vx '## \[Unreleased\]' || true)
if grep -Evq '^## \[(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$' <<<"$sections" && [ -n "$sections" ]; then
  fail "CHANGELOG.md has a section heading that is not '## [X.Y.Z] - YYYY-MM-DD'"
fi
versions=$(sed -E 's/^## \[([^]]*)\].*/\1/' <<<"$sections")
[ "$versions" = "$(sort -rV <<<"$versions")" ] || fail "CHANGELOG.md's sections are not newest first"
pass

echo "ok: $tests prepare-release tests"
