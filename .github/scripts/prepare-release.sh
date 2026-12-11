#!/usr/bin/env bash
# Roll CHANGELOG.md's [Unreleased] entries into the section of a release.
#
#   prepare-release.sh VERSION DATE PREVIOUS [CHANGELOG]
#
# VERSION is the release as X.Y.Z, DATE its day as YYYY-MM-DD and PREVIOUS the
# newest version already released, which VERSION must be newer than. Writes
# "## [VERSION] - DATE" under the [Unreleased] heading and points the compare
# links at the new tag. Changes nothing unless every check passes, and does no
# git or network work: the caller finds PREVIOUS and commits the file.
#
# The roll is committed before its release is tagged: PREVIOUS is the newest
# published tag, and the new section names a version that has no tag yet.
# prepare-release.yml calls this script. See docs/releases.md.

set -euo pipefail

# Releases stay on this major version; see docs/releases.md, Version rules.
readonly RELEASE_MAJOR=0
readonly VERSION_RE='^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$'

die() {
  echo "${0##*/}: $*" >&2
  exit 1
}

# newer_than A B: A is a strictly newer X.Y.Z than B.
newer_than() {
  local -a new old
  local i
  IFS=. read -r -a new <<<"$1"
  IFS=. read -r -a old <<<"$2"
  for i in 0 1 2; do
    if [ "${new[i]}" -gt "${old[i]}" ]; then return 0; fi
    if [ "${new[i]}" -lt "${old[i]}" ]; then return 1; fi
  done
  return 1
}

# has_unreleased FILE: [Unreleased] holds a line that is neither blank nor a
# subsection heading.
has_unreleased() {
  awk '
    /^## \[/ { in_unreleased = ($0 == "## [Unreleased]"); next }
    /^\[[^]]*\]: / { in_unreleased = 0 }
    in_unreleased && /[^[:space:]]/ && !/^#/ { found = 1 }
    END { exit !found }
  ' "$1"
}

# released_versions FILE: the version of each dated section, in file order.
released_versions() {
  awk '/^## \[[0-9.]+\] - [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ {
    print substr($2, 2, length($2) - 2)
  }' "$1"
}

main() {
  if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
    echo "usage: prepare-release.sh VERSION DATE PREVIOUS [CHANGELOG]" >&2
    return 2
  fi

  local version=$1 date=$2 previous=$3 changelog=${4:-CHANGELOG.md}
  local date_re='^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
  local rolled newest

  [[ "$version" =~ $VERSION_RE ]] || die "invalid version: $version (want X.Y.Z)"
  [[ "$date" =~ $date_re ]] || die "invalid date: $date (want YYYY-MM-DD)"
  [[ "$previous" =~ $VERSION_RE ]] || die "invalid previous version: $previous (want X.Y.Z)"
  [ "${version%%.*}" = "$RELEASE_MAJOR" ] ||
    die "$version leaves the v$RELEASE_MAJOR release line; graduating takes a release-policy change"
  newer_than "$version" "$previous" || die "$version is not newer than $previous"

  [ -f "$changelog" ] || die "not found: $changelog"
  [ "$(grep -cx '## \[Unreleased\]' "$changelog")" = 1 ] ||
    die "$changelog needs exactly one [Unreleased] section"
  if grep -q "^## \[${version//./[.]}\]" "$changelog"; then
    die "$changelog already has a [$version] section"
  fi
  # A section newer than PREVIOUS is a release that merged and never published.
  newest=$(released_versions "$changelog" | sed -n 1p)
  if [ -n "$newest" ]; then
    [[ "$newest" =~ $VERSION_RE ]] || die "$changelog has a section for $newest, which is not X.Y.Z"
    if newer_than "$newest" "$previous"; then
      die "$changelog has a [$newest] section but the newest release is $previous; publish $newest, or move its entries back under [Unreleased] and delete its heading and link"
    fi
  fi
  has_unreleased "$changelog" || die "nothing under [Unreleased] in $changelog"
  if [ "$(grep -c '^\[Unreleased\]: ' "$changelog")" != 1 ] ||
    ! grep -q '^\[Unreleased\]: .*/compare/' "$changelog"; then
    die "$changelog needs exactly one [Unreleased] compare link"
  fi

  rolled=$(awk -v version="$version" -v date="$date" -v previous="$previous" '
    $0 == "## [Unreleased]" {
      print; print ""; print "## [" version "] - " date
      next
    }
    /^\[Unreleased\]: / {
      base = $2; sub(/\/compare\/.*$/, "", base)
      print "[Unreleased]: " base "/compare/v" version "...HEAD"
      print "[" version "]: " base "/compare/v" previous "...v" version
      next
    }
    { print }
  ' "$changelog")

  printf '%s\n' "$rolled" >"$changelog"
  echo "prepare-release: $previous -> $version ($date)"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
