#!/usr/bin/env bash
# Read or write a copy of the attestation-api digest.
#
#   chart-attestation-api-digest.sh get [FILE]
#   chart-attestation-api-digest.sh set sha256:HEX [FILE]
#
# FILE is the chart's components.yaml or cmd/ta-kata/Dockerfile, whose
# attester stage is a second copy. Without FILE, get reads the chart and set
# writes both, so a hand bump cannot leave one behind.
#
# .github/build-pins.json's attestation_api_digest is the pin; the chart's
# attestationApi pinnedDigest (what `c8s install` runs on the host) is a copy
# of it. pin-watch writes the copy with `set`, pin-hygiene compares `get` to
# the manifest, and a hand bump runs `set`. The file is rewritten in place
# with the one line changed, so its comments survive. Exactly one pinnedDigest
# line must exist; anything else is an error, not a guess.

set -euo pipefail

die() {
  echo "chart-attestation-api-digest: $*" >&2
  exit 1
}

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
default_values="$script_dir/../../charts/lib/files/components.yaml"

# shape FILE: set prefix and suffix to what surrounds the digest on its line,
# the chart's pinnedDigest scalar or a Dockerfile's named attester stage.
shape() {
  case "$(basename -- "$1")" in
    Dockerfile) prefix='(FROM ghcr\.io/confidential-dot-ai/attestation-api@)' suffix='( AS attester)' ;;
    *) prefix='([[:space:]]*pinnedDigest:[[:space:]]*)' suffix='()' ;;
  esac
  pattern="^${prefix}sha256:[0-9a-f]{64}${suffix}\$"
}

current() {
  local values=$1 lines
  shape "$values"
  lines=$(grep -cE "$pattern" "$values" || true)
  [[ "$lines" == 1 ]] || die "expected exactly one attestation-api digest line in $values, found $lines"
  grep -E "$pattern" "$values" | grep -oE 'sha256:[0-9a-f]{64}'
}

case "${1:-}" in
  get)
    [[ $# -le 2 ]] || die "usage: get [FILE]"
    current "${2:-$default_values}"
    ;;
  set)
    [[ $# -ge 2 && $# -le 3 ]] || die "usage: set sha256:HEX [FILE]"
    digest=$2
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "$digest is not an OCI digest (sha256:<64 lowercase hex>)"
    files=("${3:-$default_values}")
    [[ $# -eq 3 ]] || files+=("$script_dir/../../cmd/ta-kata/Dockerfile")
    # Every file is checked before any is written.
    for values in "${files[@]}"; do current "$values" >/dev/null; done
    for values in "${files[@]}"; do
      shape "$values"
      # '#' delimits: the Dockerfile prefix holds '/'.
      sed -i -E "s#^${prefix}sha256:[0-9a-f]{64}${suffix}\$#\1${digest}\2#" "$values"
      [[ "$(current "$values")" == "$digest" ]] || die "the digest in $values was not rewritten to $digest"
    done
    ;;
  *)
    die "usage: get [FILE] | set sha256:HEX [FILE]"
    ;;
esac
