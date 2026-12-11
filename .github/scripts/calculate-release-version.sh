#!/usr/bin/env bash
# Decide whether a push to main is a release and write the decision to
# GITHUB_OUTPUT for .github/workflows/semver-tag.yml.
#
# A push releases vX.Y.Z when "## [X.Y.Z] - DATE" is the newest released
# section of CHANGELOG.md and the push added it, which merging the pull
# request of prepare-release.yml does. The release names TARGET_SHA, the head
# of that push. A re-run for a commit that already carries the tag repairs or
# verifies that release. Any other push publishes nothing. See
# docs/releases.md.
#
# Inputs (env):
#   BEFORE_SHA     commit main named before the push.
#   TARGET_SHA     full commit SHA whose Docker build passed.
#   GITHUB_OUTPUT  step output file.

set -euo pipefail

# For RELEASE_MAJOR, VERSION_RE, newer_than and released_versions.
# shellcheck source-path=SCRIPTDIR
source "$(dirname -- "${BASH_SOURCE[0]}")/prepare-release.sh"

: "${BEFORE_SHA:?BEFORE_SHA must be set}"
: "${TARGET_SHA:?TARGET_SHA must be set}"
: "${GITHUB_OUTPUT:?GITHUB_OUTPUT must be set}"

readonly STABLE_TAG_RE='^v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$'

fail() {
  echo "::error::$*"
  exit 1
}

no_release() {
  echo "$*"
  echo "publish=false" >> "$GITHUB_OUTPUT"
  exit 0
}

# sections REV: the version of each released section of REV's changelog,
# newest first, or nothing when REV has no changelog.
sections() {
  local changelog
  changelog=$(git show "$1:CHANGELOG.md" 2>/dev/null) || return 0
  released_versions /dev/stdin <<<"$changelog"
}

# newest_stable: the highest of the vX.Y.Z tags on stdin, or nothing.
newest_stable() { { grep -E "$STABLE_TAG_RE" || true; } | sort -V | tail -n 1; }

test "$(git rev-parse HEAD)" = "$TARGET_SHA"
git cat-file -e "$BEFORE_SHA^{commit}" 2>/dev/null ||
  fail "the commit main named before this push is unknown: $BEFORE_SHA"
git merge-base --is-ancestor "$BEFORE_SHA" "$TARGET_SHA" ||
  fail "$BEFORE_SHA is not an ancestor of $TARGET_SHA"

version=$(sections "$TARGET_SHA" | sed -n 1p)
before=$(sections "$BEFORE_SHA")
[ -n "$version" ] || no_release "CHANGELOG.md has no released section"
candidate="v$version"

if git show-ref --verify --quiet "refs/tags/$candidate"; then
  if [ "$(git rev-parse "$candidate^{commit}")" != "$TARGET_SHA" ]; then
    grep -Fxq -- "$version" <<<"$before" ||
      fail "this push adds the $candidate section, but $candidate already names another commit"
    no_release "nothing to release since $candidate"
  fi
  echo "repairing or verifying $candidate for $TARGET_SHA"
elif grep -Fxq -- "$version" <<<"$before"; then
  echo "::warning::CHANGELOG.md names $candidate, which has no tag; re-run the Docker run of the push that added its section"
  no_release "this push did not add the $candidate section"
else
  [[ "$version" =~ $VERSION_RE ]] || fail "CHANGELOG.md's new section is not a version X.Y.Z: $version"
  if [ "${version%%.*}" != "$RELEASE_MAJOR" ]; then
    fail "$candidate leaves the v$RELEASE_MAJOR release line; graduating takes a release-policy change"
  fi
  latest=$(git tag --list 'v*' | newest_stable)
  if [ -n "$latest" ] && ! newer_than "$version" "${latest#v}"; then
    fail "$candidate is not newer than $latest"
  fi
  # The section under the new one is a release that must have published.
  under=$(sections "$TARGET_SHA" | sed -n 2p)
  if [ -n "$under" ] && ! git show-ref --verify --quiet "refs/tags/v$under"; then
    fail "$candidate follows v$under, which has a changelog section and no tag; publish or remove it first"
  fi
  echo "releasing $candidate from $TARGET_SHA"
fi

series="${version%.*}"
update_series=false
if [ "$({ git tag --list "v$series.*"; echo "$candidate"; } | newest_stable)" = "$candidate" ]; then
  update_series=true
fi
update_latest=false
if [ "$({ git tag --list 'v*'; echo "$candidate"; } | newest_stable)" = "$candidate" ]; then
  update_latest=true
fi

{
  echo "publish=true"
  echo "tag=$candidate"
  echo "update-latest=$update_latest"
  echo "update-series=$update_series"
  echo "version=$version"
} >> "$GITHUB_OUTPUT"
