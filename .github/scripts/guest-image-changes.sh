#!/usr/bin/env bash
# Classify whether a main-branch push needs to rebuild the worker and/or Trust
# Authority guest images, or can alias unchanged tags from an earlier published
# commit. Every ambiguous or failing check fails closed to a full build.
#
# Usage:
#   guest-image-changes.sh classify CURRENT_MANIFEST BASE_MANIFEST CHANGED_PATHS_ZERO [RELEASE_TAG]
#   guest-image-changes.sh resolve-before REPO HEAD_SHA

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly SCRIPT_DIR
readonly REPRO_GATE_CHANGES="$SCRIPT_DIR/repro-gate-changes"
readonly DEFAULT_REGISTRY="ghcr.io/confidential-dot-ai/guests"

die() {
  echo "guest-image-changes: $*" >&2
  exit 1
}

usage() {
  cat >&2 <<'EOF'
usage:
  guest-image-changes.sh classify CURRENT_MANIFEST BASE_MANIFEST CHANGED_PATHS_ZERO [RELEASE_TAG]
  guest-image-changes.sh resolve-before REPO HEAD_SHA
EOF
  exit 2
}

bounded() {
  local seconds="${GUEST_BEFORE_TIMEOUT:-60}"
  timeout --kill-after=5s "${seconds}s" "$@"
}

is_non_shipped_aux() {
  case "$1" in
    *_test.go | *.md | */testdata/* | testdata/*) return 0 ;;
    *) return 1 ;;
  esac
}

classify() {
  if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
    usage
  fi

  local current_manifest=$1 base_manifest=$2 changed_paths=$3 release_tag=${4:-}
  local worker=false ta=false repro_out repro_image path

  # Releases always build every guest image fresh so promote-release and
  # sign-guests receive digests recorded by this exact run.
  if [ -n "$release_tag" ]; then
    if [[ ! "$release_tag" =~ ^v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$ ]]; then
      die "invalid release tag: $release_tag"
    fi
    printf 'worker=true\nta=true\n'
    return 0
  fi

  [ -f "$changed_paths" ] || die "changed-path list not found: $changed_paths"

  # Reuse repro-gate-changes for the worker image's own measured build inputs
  # and pin-manifest validation.
  repro_out=$(bash "$REPRO_GATE_CHANGES" "$current_manifest" "$base_manifest" "$changed_paths")
  repro_image=$(sed -n 's/^image=//p' <<<"$repro_out")
  [[ "$repro_image" =~ ^(true|false)$ ]] || die "unexpected repro-gate-changes output: $repro_out"
  if [ "$repro_image" = true ]; then
    worker=true
  fi

  # The Trust Authority image consumes confos, mkosi and the pinned
  # attestation-api digest (not attestation_rs_ref or human-readable *_tag).
  if ! jq -e -s '
      map(.builds["node-image"] | {confos_ref, attestation_api_digest, mkosi_ref, mkosi_version})
      | .[0] == .[1]' \
    "$base_manifest" "$current_manifest" >/dev/null; then
    ta=true
  fi

  while IFS= read -r -d '' path; do
    case "$path" in
      .github/scripts/pin-manifest.sh | \
        .github/scripts/host-deps.sh | \
        .github/scripts/guest-image-changes.sh | \
        .github/scripts/retag-guest-images.sh | \
        .github/scripts/repro-gate-changes | \
        .github/scripts/docker-build-matrix.sh | \
        .github/actions/setup-mkosi/* | \
        .github/workflows/c8s-image.yml | \
        .github/workflows/c8s-image-publish.yml | \
        .github/workflows/docker.yml)
        worker=true
        ta=true
        ;;
      go.mod | go.sum | */go.mod | */go.sum | go.work | go.work.sum | Makefile | \
        charts/* | \
        images/node-guest/worker/embed.go | \
        images/node-guest/worker/image-policy.yaml.in)
        # Embedded into build/c8s (c8s-operator), which both guest images bake.
        worker=true
        ta=true
        ;;
      api/* | pkg/* | internal/* | cmd/c8s/*)
        # Compiled into build/c8s -> c8s-operator (baked by both worker and TA).
        if ! is_non_shipped_aux "$path"; then
          worker=true
          ta=true
        fi
        ;;
      cmd/nri-image-policy/* | cmd/armtls-mesh/* | cmd/volumed/*)
        # Resolved by images/node-guest/worker/mkosi.sync only; TA does not bake them.
        if ! is_non_shipped_aux "$path"; then
          worker=true
        fi
        ;;
      images/ta-guest/ta/mkosi.extra/*)
        # Copied whole into the Trust Authority image; no exemption reaches it.
        ta=true
        ;;
      images/ta-guest/*.md)
        # Docs beside the TA profile; never baked.
        ;;
      images/ta-guest/*)
        ta=true
        ;;
    esac
  done <"$changed_paths"

  printf 'worker=%s\nta=%s\n' "$worker" "$ta"
}

all_guest_tags_present() {
  local short=$1 registry="${GUEST_REGISTRY:-$DEFAULT_REGISTRY}" entry repo suffix digest
  command -v oras >/dev/null 2>&1 || return 1
  for entry in \
    "worker:-tdx-kubevirt" \
    "worker:-tdx" \
    "worker:-sev-snp-kubevirt" \
    "worker:-sev-snp" \
    "trust-authority:-kubevirt" \
    "trust-authority:"; do
    repo="${entry%%:*}"
    suffix="${entry#*:}"
    digest=$(bounded oras resolve "${registry}/${repo}:sha-${short}${suffix}" 2>/dev/null || true)
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  done
  return 0
}

any_guest_tag_present() {
  local short=$1 registry="${GUEST_REGISTRY:-$DEFAULT_REGISTRY}" entry repo suffix digest
  command -v oras >/dev/null 2>&1 || return 1
  for entry in \
    "worker:-tdx-kubevirt" \
    "worker:-tdx" \
    "worker:-sev-snp-kubevirt" \
    "worker:-sev-snp" \
    "trust-authority:-kubevirt" \
    "trust-authority:"; do
    repo="${entry%%:*}"
    suffix="${entry#*:}"
    digest=$(bounded oras resolve "${registry}/${repo}:sha-${short}${suffix}" 2>/dev/null || true)
    if [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
      return 0
    fi
  done
  return 1
}

iso_to_epoch() {
  local ts=$1
  date -u -d "$ts" +%s 2>/dev/null || echo 0
}

resolve_before() {
  if [ "$#" -ne 2 ]; then
    usage
  fi

  local repo=$1 head_sha=$2
  local max_depth="${GUEST_BEFORE_MAX_DEPTH:-10}"
  local grace_seconds="${GUEST_INFLIGHT_GRACE_SECONDS:-300}"
  local self_run_id="${GITHUB_RUN_ID:-0}"
  local now_epoch docker_runs manual_docker_runs guest_runs manual_runs cand run_info status conclusion updated_at updated_epoch age
  local pub_info pub_active pub_latest_conclusion pub_created_at manual_override

  [[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "invalid repository: $repo"
  [[ "$head_sha" =~ ^[0-9a-f]{40}$ ]] || die "HEAD_SHA must be a 40-hex commit SHA: $head_sha"
  [[ "$self_run_id" =~ ^[0-9]+$ ]] || self_run_id=0

  if [ "$(git rev-parse HEAD)" != "$head_sha" ]; then
    die "checked-out HEAD does not match $head_sha"
  fi

  mapfile -t ancestors < <(git rev-list --first-parent --skip=1 --max-count="$max_depth" "$head_sha")
  if [ "${#ancestors[@]}" -eq 0 ]; then
    echo "before="
    return 0
  fi

  if ! docker_runs=$(bounded gh api "repos/$repo/actions/workflows/docker.yml/runs?branch=main&event=push&per_page=30" 2>/dev/null); then
    echo "guest-image-changes: could not list docker.yml runs; falling back to full build" >&2
    echo "before="
    return 0
  fi

  if ! guest_runs=$(bounded gh api "repos/$repo/actions/workflows/c8s-image-publish.yml/runs?event=workflow_run&per_page=30" 2>/dev/null); then
    echo "guest-image-changes: could not list c8s-image-publish.yml runs; falling back to full build" >&2
    echo "before="
    return 0
  fi

  if ! manual_runs=$(bounded gh api "repos/$repo/actions/workflows/c8s-image-manual.yml/runs?event=workflow_dispatch&per_page=20" 2>/dev/null); then
    echo "guest-image-changes: could not list c8s-image-manual.yml runs; falling back to full build" >&2
    echo "before="
    return 0
  fi

  if ! manual_docker_runs=$(bounded gh api "repos/$repo/actions/workflows/docker.yml/runs?event=workflow_dispatch&per_page=20" 2>/dev/null); then
    echo "guest-image-changes: could not list manual docker.yml runs; falling back to full build" >&2
    echo "before="
    return 0
  fi

  now_epoch="${GUEST_BEFORE_NOW_EPOCH:-$(date -u +%s)}"

  for cand in "${ancestors[@]}"; do
    [[ "$cand" =~ ^[0-9a-f]{40}$ ]] || continue
    git cat-file -e "${cand}:.github/build-pins.json" 2>/dev/null || continue

    run_info=$(jq -r --arg sha "$cand" '
      [.workflow_runs[] | select(.head_sha == $sha)] | sort_by(.run_number) | last // empty
      | [(.status // ""), (.conclusion // ""), (.updated_at // "")] | join("|")
    ' <<<"$docker_runs" 2>/dev/null || true)
    [ -n "$run_info" ] || continue

    IFS='|' read -r status conclusion updated_at <<<"$run_info"
    if [ "$status" = "completed" ] && [ "$conclusion" != "success" ]; then
      continue
    fi

    # Match c8s-image-publish.yml runs for this exact candidate via exact
    # run-name equality (prevents fork PR branch names from colliding).
    pub_info=$(jq -r --arg title "c8s-image BUILDS (main push $cand)" --argjson self "$self_run_id" '
      [.workflow_runs[]
        | select(.id != $self and (.display_title // "") == $title)] as $runs |
      (($runs | map(select(.status != "completed")) | length) > 0) as $active |
      ($runs | sort_by(.run_number // .id) | last) as $latest_run |
      (($latest_run | select(.status == "completed") | .conclusion) // "") as $latest |
      (($latest_run | .created_at) // "") as $created |
      [($active | tostring), $latest, $created] | join("|")
    ' <<<"$guest_runs" 2>/dev/null || echo "false||")
    IFS='|' read -r pub_active pub_latest_conclusion pub_created_at <<<"$pub_info"

    # A manual c8s-image-manual.yml dispatch (e.g. publish-ref-images.sh with
    # --confos-ref override) or manual docker.yml dispatch (refreshing baked
    # component images) can invalidate sha-<short>* tags even if the run later
    # fails or is cancelled on another matrix leg (fail-fast: false). Fail
    # closed if either ran after this candidate's automatic publication started.
    if [ -n "$pub_created_at" ]; then
      manual_override=$(jq -r -s --arg since "$pub_created_at" '
        [.[].workflow_runs[]
          | select((.updated_at // .created_at // "") >= $since)]
        | length > 0
      ' <<<"$manual_runs"$'\n'"$manual_docker_runs" 2>/dev/null || echo "true")
      if [ "$manual_override" = "true" ]; then
        echo "guest-image-changes: skipping $cand (manual guest or Docker build ran after automatic publish)" >&2
        continue
      fi
    fi

    # A Docker rerun can replace components before its guest run appears.
    if [[ "$pub_latest_conclusion" == success && ( "$status" != completed || -z "$updated_at" || "$pub_created_at" < "$updated_at" ) ]]; then
      continue
    fi
    # Accept candidate if its automatic publication succeeded and all 6 tags exist in GHCR.
    if [ "$pub_latest_conclusion" = "success" ] && all_guest_tags_present "${cand:0:7}"; then
      printf 'before=%s\n' "$cand"
      return 0
    fi

    # If tags already exist on GHCR without a completed automatic publish (for
    # example from an earlier manual override before a rerun started), do not
    # accept an in-flight publish because retag-guest-images.sh would copy the
    # pre-existing tags immediately instead of waiting for fresh outputs.
    if [ "$pub_latest_conclusion" != "success" ] && any_guest_tag_present "${cand:0:7}"; then
      echo "guest-image-changes: skipping $cand (pre-existing tags present without completed automatic publish)" >&2
      continue
    fi

    # Accept if this candidate's own Docker or guest-publish run is still in flight.
    if [ "$status" != "completed" ] || [ "$pub_active" = "true" ]; then
      printf 'before=%s\n' "$cand"
      return 0
    fi

    # Skip immediately if this candidate's latest publish run already failed
    # instead of stalling retag-unchanged on the grace window.
    if [ -n "$pub_latest_conclusion" ] && [ "$pub_latest_conclusion" != "success" ]; then
      echo "guest-image-changes: skipping $cand (latest publish run concluded $pub_latest_conclusion)" >&2
      continue
    fi

    # Accept during the brief workflow_run dispatch window after Docker finishes
    # when no publish run has appeared for this candidate yet.
    if [ -z "$pub_latest_conclusion" ] && [ -n "$updated_at" ]; then
      updated_epoch=$(iso_to_epoch "$updated_at")
      age=$((now_epoch - updated_epoch))
      if [ "$updated_epoch" -gt 0 ] && [ "$age" -lt "$grace_seconds" ]; then
        printf 'before=%s\n' "$cand"
        return 0
      fi
    fi

    echo "guest-image-changes: skipping $cand (guest tags absent and no active publish run)" >&2
  done

  echo "before="
}

main() {
  (($# > 0)) || usage
  local cmd=$1
  shift
  case "$cmd" in
    classify) classify "$@" ;;
    resolve-before) resolve_before "$@" ;;
    *) usage ;;
  esac
}

main "$@"
