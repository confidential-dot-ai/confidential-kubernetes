#!/usr/bin/env bash
# Alias unchanged guest-image commit tags from sha-<before> to sha-<head> using
# resolved immutable digests, without touching floating tags or release aliases.
# Waits boundedly for <before> tags when an earlier main publish is still in
# flight, and fails closed if any expected tag does not appear.
#
# Usage:
#   retag-guest-images.sh --before <40-hex> --head <40-hex> [--worker] [--ta]

set -euo pipefail

readonly DEFAULT_REGISTRY="ghcr.io/confidential-dot-ai/guests"

die() {
  echo "::error::retag-guest-images: $*" >&2
  exit 1
}

usage() {
  echo "usage: retag-guest-images.sh --before <40-hex> --head <40-hex> [--worker] [--ta]" >&2
  exit 2
}

bounded() {
  local seconds="${RETAG_ORAS_TIMEOUT:-120}"
  timeout --kill-after=5s "${seconds}s" "$@"
}

# Return 0 (digest on stdout) if ref resolves, 1 if confirmed absent, 2 on error.
resolve_digest() {
  local ref=$1 out rc=0
  out=$(bounded oras resolve "$ref" 2>&1) || rc=$?
  if [ "$rc" -eq 0 ] && [[ "$out" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    printf '%s\n' "$out"
    return 0
  fi
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] &&
     grep -qiE 'not found|manifest unknown|manifest_unknown|name_unknown|\b404\b' <<<"$out"; then
    return 1
  fi
  echo "retag-guest-images: resolve error for ${ref} (rc=${rc}): ${out}" >&2
  return 2
}

main() {
  local before_sha="" head_sha="" do_worker=false do_ta=false
  local registry="${GUEST_REGISTRY:-$DEFAULT_REGISTRY}"
  local wait_seconds="${RETAG_WAIT_SECONDS:-3600}"
  local poll_seconds="${RETAG_POLL_SECONDS:-30}"

  while (($# > 0)); do
    case "$1" in
      --before)
        (($# >= 2)) || usage
        before_sha=$2
        shift 2
        ;;
      --head)
        (($# >= 2)) || usage
        head_sha=$2
        shift 2
        ;;
      --worker)
        do_worker=true
        shift
        ;;
      --ta)
        do_ta=true
        shift
        ;;
      *) usage ;;
    esac
  done

  [[ "$before_sha" =~ ^[0-9a-f]{40}$ ]] && [[ ! "$before_sha" =~ ^0+$ ]] ||
    die "--before must be a non-zero 40-hex commit SHA (got '${before_sha}')"
  [[ "$head_sha" =~ ^[0-9a-f]{40}$ ]] && [[ ! "$head_sha" =~ ^0+$ ]] ||
    die "--head must be a non-zero 40-hex commit SHA (got '${head_sha}')"
  [ "$before_sha" != "$head_sha" ] ||
    die "--before and --head must differ ($head_sha)"
  if [ "$do_worker" != true ] && [ "$do_ta" != true ]; then
    die "select at least one of --worker or --ta"
  fi
  [[ "$wait_seconds" =~ ^[0-9]+$ ]] || die "RETAG_WAIT_SECONDS must be a non-negative integer"
  [[ "$poll_seconds" =~ ^[0-9]+$ ]] && [ "$poll_seconds" -ge 1 ] ||
    die "RETAG_POLL_SECONDS must be a positive integer"

  local before_short="${before_sha:0:7}"
  local head_short="${head_sha:0:7}"
  local targets=()
  # KubeVirt CDI first, raw ORAS artifact last — matches c8s-image.yml so a
  # partial failure leaves the raw artifact missing and retries cleanly.
  if [ "$do_worker" = true ]; then
    targets+=(
      "worker:-tdx-kubevirt"
      "worker:-tdx"
      "worker:-sev-snp-kubevirt"
      "worker:-sev-snp"
    )
  fi
  if [ "$do_ta" = true ]; then
    targets+=(
      "trust-authority:-kubevirt"
      "trust-authority:"
    )
  fi

  # Shared wait budget across all targets in this invocation.
  local deadline=$((SECONDS + wait_seconds))
  local entry repo suffix image src_tag dst_tag digest existing verified remaining sleep_for rc

  for entry in "${targets[@]}"; do
    repo="${entry%%:*}"
    suffix="${entry#*:}"
    image="${registry}/${repo}"
    src_tag="sha-${before_short}${suffix}"
    dst_tag="sha-${head_short}${suffix}"

    rc=0
    existing=$(resolve_digest "${image}:${dst_tag}") || rc=$?
    if [ "$rc" -eq 0 ]; then
      echo "==> ${image}:${dst_tag} already exists (${existing}); kept"
      continue
    elif [ "$rc" -ne 1 ]; then
      die "could not verify absence of ${image}:${dst_tag}; refusing to overwrite"
    fi

    digest=""
    while true; do
      if digest=$(resolve_digest "${image}:${src_tag}"); then
        break
      fi
      rc=0
      existing=$(resolve_digest "${image}:${dst_tag}") || rc=$?
      if [ "$rc" -eq 0 ]; then
        echo "==> ${image}:${dst_tag} appeared during wait (${existing}); kept"
        digest=""
        break
      elif [ "$rc" -ne 1 ]; then
        die "could not verify absence of ${image}:${dst_tag} while waiting; refusing to overwrite"
      fi
      remaining=$((deadline - SECONDS))
      if [ "$remaining" -le 0 ]; then
        die "${image}:${src_tag} did not appear within ${wait_seconds}s; dispatch c8s-image-manual.yml at ${before_sha} or ${head_sha} to publish it"
      fi
      sleep_for=$poll_seconds
      if [ "$remaining" -lt "$sleep_for" ]; then
        sleep_for=$remaining
      fi
      echo "waiting for ${image}:${src_tag} (${remaining}s remaining)"
      sleep "$sleep_for"
    done

    [ -n "$digest" ] || continue

    # Re-check dst_tag unconditionally (failing closed on lookup errors) so a
    # concurrent manual rebuild that landed during the source resolve is never
    # overwritten.
    rc=0
    existing=$(resolve_digest "${image}:${dst_tag}") || rc=$?
    if [ "$rc" -eq 0 ]; then
      echo "==> ${image}:${dst_tag} already exists (${existing}); kept"
      continue
    elif [ "$rc" -ne 1 ]; then
      die "could not verify absence of ${image}:${dst_tag} before tagging; refusing to overwrite"
    fi

    echo "==> oras tag ${image}@${digest} ${dst_tag} (from ${src_tag})"
    bounded oras tag "${image}@${digest}" "${dst_tag}" ||
      die "failed to tag ${image}:${dst_tag} from ${digest}"

    verified=$(resolve_digest "${image}:${dst_tag}") ||
      die "${image}:${dst_tag} did not resolve after tagging"
    [ "$verified" = "$digest" ] ||
      die "${image}:${dst_tag} resolved to ${verified}, want ${digest}"
  done
}

main "$@"
