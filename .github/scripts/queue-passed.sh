#!/usr/bin/env bash
# Whether a merge queue run of this workflow already passed the same change.
#
#   queue-passed.sh OWNER/REPO WORKFLOW_PATH PREFIX TREE BASE_TREE
#
# Prints "true" when an unexpired PREFIX-TREE-BASE_TREE artifact was uploaded
# by a successful merge_group run of WORKFLOW_PATH whose commit has TREE, and
# "false" otherwise. The base tree is part of the name because the coverage
# gate and the path filters judge the change against the base, not the tree
# alone. Only a merge_group run counts: a pull request run executes the pull
# request's own workflow file and could upload any name. A lookup that fails
# prints "false", so the jobs run.

set -euo pipefail

[[ $# -eq 5 ]] || { echo "usage: queue-passed.sh OWNER/REPO WORKFLOW_PATH PREFIX TREE BASE_TREE" >&2; exit 2; }
repo=$1 workflow=$2 prefix=$3 tree=$4 base_tree=$5
[[ "$prefix" =~ ^[A-Za-z0-9-]+$ ]] || { echo "the prefix takes letters, digits and dashes" >&2; exit 2; }
[[ "$tree" =~ ^[0-9a-f]{40}$ && "$base_tree" =~ ^[0-9a-f]{40}$ ]] || { echo "trees must be 40 hex digits" >&2; exit 2; }
artifact="$prefix-$tree-$base_tree"

if ! runs=$(gh api "repos/$repo/actions/artifacts?name=$artifact&per_page=100" \
  --jq '.artifacts[] | select(.expired | not) | .workflow_run.id'); then
  echo "::warning::could not list $artifact; running the jobs" >&2
  echo false
  exit 0
fi
for run in $runs; do
  [[ "$run" =~ ^[0-9]+$ ]] || continue
  facts=$(gh api "repos/$repo/actions/runs/$run" \
    --jq '[.event, .path, .conclusion, (.head_branch | startswith("gh-readonly-queue/")), .head_sha] | join(" ")') || continue
  read -r event path conclusion queue_branch head_sha <<<"$facts"
  [[ "$event $path $conclusion $queue_branch" == "merge_group $workflow success true" ]] || continue
  [[ "$head_sha" =~ ^[0-9a-f]{40}$ ]] || continue
  run_tree=$(gh api "repos/$repo/git/commits/$head_sha" --jq .tree.sha) || continue
  if [[ "$run_tree" == "$tree" ]]; then
    echo "run $run passed this change" >&2
    echo true
    exit 0
  fi
done
echo false
