#!/usr/bin/env bash
# merge-group-own.sh: for a merge queue run, print true when this entry's
# pull request and every one ahead of it in the queue, which the group holds
# too, come from this repository's own branches and from no bot; print false
# otherwise, and whenever that cannot be read. Reads the queue itself, not
# commit messages, and only while the entry still points at this commit.
# Needs GITHUB_REF, GITHUB_SHA, GITHUB_REPOSITORY, BASE_REF and gh's token.
set -uo pipefail
no() { echo "::notice::merge group not known to be this repository's own: $1" >&2; echo false; exit 0; }
pr=$(sed -nE 's|^refs/heads/gh-readonly-queue/.+/pr-([0-9]+)-[0-9a-f]+$|\1|p' <<<"${GITHUB_REF:-}")
[ -n "$pr" ] || no "$GITHUB_REF names no queue entry"
# shellcheck disable=SC2016 # GraphQL variables, not shell.
query='query($owner: String!, $name: String!, $branch: String!) {
  repository(owner: $owner, name: $name) { mergeQueue(branch: $branch) {
    entries(first: 100) { nodes { position headCommit { oid } pullRequest { number isCrossRepository author { __typename } } } }
  } }
}'
entries=$(gh api graphql -f query="$query" -f owner="${GITHUB_REPOSITORY%/*}" \
  -f name="${GITHUB_REPOSITORY#*/}" -f branch="${BASE_REF#refs/heads/}" \
  --jq '.data.repository.mergeQueue.entries.nodes') || no "the queue could not be read"
position=$(jq -r --arg pr "$pr" --arg sha "$GITHUB_SHA" \
  '.[] | select(.pullRequest.number == ($pr | tonumber) and .headCommit.oid == $sha) | .position' <<<"$entries") || no "the queue's answer could not be read"
[ -n "$position" ] || no "no queue entry for #$pr at $GITHUB_SHA"
# More entries than one page holds: some ahead of this one may be unseen.
[ "$(jq 'length' <<<"$entries")" -lt 100 ] || no "the queue is longer than one page"
others=$(jq -r --argjson pos "$position" \
  '.[] | select(.position <= $pos and (.pullRequest.isCrossRepository or .pullRequest.author.__typename != "User")) | "#\(.pullRequest.number)"' <<<"$entries" | tr '\n' ' ') || no "the queue's answer could not be read"
[ -z "$others" ] || no "it carries a fork's or a bot's pull request: $others"
echo true
