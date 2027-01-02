#!/usr/bin/env bash
# Check one confos boot manifest against its pin.
#
#   boot-manifest-pin.sh NAME SHA256 CONFOS_TAG CONFOS_REF
#
# NAME is the boot image, boot-ta or boot-worker. The release file
# NAME.boot-manifest.json of confos CONFOS_TAG must hash to SHA256, and its
# Sigstore bundle NAME.boot-manifest.json.sigstore.json must verify for confos
# boot-release.yml at that tag and commit. The manifest must be one JSON object
# that names its schema, NAME, CONFOS_TAG as its version and CONFOS_REF as its
# source commit. A boot-worker manifest must also name the LINUX_VERSION of
# kernel/version at CONFOS_REF. The caller checks that confos CONFOS_TAG names
# the commit CONFOS_REF (release-pin.sh). Needs curl, cosign and jq.

set -euo pipefail
shopt -s inherit_errexit

confos=confidential-dot-ai/confidential-os-builder
release_base=https://github.com/$confos/releases/download
raw_base=https://raw.githubusercontent.com/$confos
issuer=https://token.actions.githubusercontent.com
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

die() {
  echo "boot-manifest-pin: $*" >&2
  exit 1
}

bounded() { timeout --kill-after=5s 120s "$@"; }

fetch() { bounded curl -fsSL --retry 3 -o "$2" "$1"; }

require_pin_shape() {
  local name=$1 sha256=$2 tag=$3 ref=$4
  [[ "$name" == boot-ta || "$name" == boot-worker ]] || die "$name is not boot-ta or boot-worker"
  [[ "$sha256" =~ ^[0-9a-f]{64}$ ]] || die "$name pin: $sha256 is not a lowercase 64-hex SHA-256"
  [[ "$tag" =~ ^v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$ ]] ||
    die "$name pin: confos tag $tag is not a release tag (vMAJOR.MINOR.PATCH)"
  [[ "$ref" =~ ^[0-9a-f]{40}$ ]] || die "$name pin: confos ref $ref is not a full lowercase 40-hex commit SHA"
}

require_pinned_bytes() {
  local name=$1 manifest=$2 sha256=$3
  [[ "$(sha256sum <"$manifest" | cut -d' ' -f1)" == "$sha256" ]] ||
    die "$name pin: the manifest bytes do not hash to the pinned SHA-256 $sha256"
}

require_release_signature() {
  local name=$1 tag=$2 ref=$3 manifest=$4 bundle=$5
  bounded cosign verify-blob \
    --bundle "$bundle" \
    --certificate-identity "https://github.com/$confos/.github/workflows/boot-release.yml@refs/tags/$tag" \
    --certificate-oidc-issuer "$issuer" \
    --certificate-github-workflow-sha "$ref" \
    "$manifest" ||
    die "$name pin: the manifest is not signed by confos boot-release.yml at $tag and $ref"
}

require_one_json_object() {
  jq -e -s 'length == 1 and (.[0] | type) == "object"' "$2" >/dev/null 2>&1 ||
    die "$1 pin: the manifest is not exactly one JSON object"
}

# manifest_field_is MANIFEST FIELD VALUE: the manifest's FIELD (a jq path) is the string VALUE.
manifest_field_is() { jq -e --arg want "$3" "$2 == \$want" "$1" >/dev/null 2>&1; }

require_manifest_names_pin() {
  local name=$1 tag=$2 ref=$3 manifest=$4
  manifest_field_is "$manifest" .schema confos.boot-manifest/v1 ||
    die "$name pin: the manifest schema is not confos.boot-manifest/v1"
  manifest_field_is "$manifest" .name "$name" || die "$name pin: the manifest name is not $name"
  manifest_field_is "$manifest" .version "$tag" || die "$name pin: the manifest version is not confos tag $tag"
  manifest_field_is "$manifest" .source.commit "$ref" ||
    die "$name pin: the manifest source commit is not confos ref $ref"
}

confos_linux_version() {
  local ref=$1 lines
  fetch "$raw_base/$ref/kernel/version" "$work/kernel-version" ||
    die "boot-worker pin: could not fetch kernel/version of confos $ref"
  mapfile -t lines < <(grep -E '^LINUX_VERSION=' "$work/kernel-version" || true)
  [[ ${#lines[@]} -eq 1 && -n "${lines[0]#LINUX_VERSION=}" ]] ||
    die "boot-worker pin: kernel/version of confos $ref does not set one non-empty LINUX_VERSION"
  printf '%s\n' "${lines[0]#LINUX_VERSION=}"
}

require_worker_kernel() {
  local manifest=$1 ref=$2 linux_version
  linux_version=$(confos_linux_version "$ref")
  manifest_field_is "$manifest" .kernel_version "$linux_version" ||
    die "boot-worker pin: the manifest kernel_version is not LINUX_VERSION $linux_version of confos $ref"
}

[[ $# -eq 4 ]] || die "usage: boot-manifest-pin.sh NAME SHA256 CONFOS_TAG CONFOS_REF"
name=$1 sha256=$2 tag=$3 ref=$4
require_pin_shape "$name" "$sha256" "$tag" "$ref"
url=$release_base/$tag/$name.boot-manifest.json
# INVARIANT: only bytes that match the pinned SHA-256 and the release signature are parsed.
fetch "$url" "$work/manifest" || die "$name pin: could not fetch the manifest $url"
require_pinned_bytes "$name" "$work/manifest" "$sha256"
fetch "$url.sigstore.json" "$work/bundle" || die "$name pin: could not fetch the Sigstore bundle $url.sigstore.json"
require_release_signature "$name" "$tag" "$ref" "$work/manifest" "$work/bundle"
require_one_json_object "$name" "$work/manifest"
require_manifest_names_pin "$name" "$tag" "$ref" "$work/manifest"
if [[ "$name" == boot-worker ]]; then
  require_worker_kernel "$work/manifest" "$ref"
fi
echo "$name pin: $url verified"
