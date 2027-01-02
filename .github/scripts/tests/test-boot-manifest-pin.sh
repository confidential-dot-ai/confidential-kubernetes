#!/usr/bin/env bash
# boot-manifest-pin.sh against fake curl and cosign that serve a confos release
# and checkout from a directory and fail any other call.
set -euo pipefail

test_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script="$test_dir/../boot-manifest-pin.sh"
# Bump: copy test-vectors/proof-schemas.json of github.com/confidential-dot-ai/attestation-spec@0c56475593261e5c5c97decb8aa2ac47d0c2f415 here, then update this digest and accepted_spec_cases.
vectors="$test_dir/boot-manifest-pin/proof-schemas.json"
vectors_sha256=4760ca50286cc5c68af8ebff6216ac6d1948a4e5f929ef93b4e0a2072090d067
accepted_spec_cases="boot-ta boot-worker"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export FAKE="$work/fake"
mkdir -p "$FAKE/releases" "$FAKE/raw" "$work/bin"

tests=0
fail() {
  echo "FAIL: $*" >&2
  exit 1
}
sha_of() { sha256sum <"$1" | cut -d' ' -f1; }

confos=confidential-dot-ai/confidential-os-builder
release_base=https://github.com/$confos/releases/download
issuer=https://token.actions.githubusercontent.com
signer() { echo "https://github.com/$confos/.github/workflows/boot-release.yml@refs/tags/$1"; }

# Serves release files from $FAKE/releases/TAG/ and checkout files from $FAKE/raw/REF/.
cat >"$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
unexpected() { echo "curl $*" >>"$FAKE/unexpected"; exit 3; }
[[ $# -ge 3 && "${*: -3:1}" == -o ]] || unexpected "$@"
out=${*: -2:1} url=${*: -1}
confos=confidential-dot-ai/confidential-os-builder
release_prefix=https://github.com/$confos/releases/download/
raw_prefix=https://raw.githubusercontent.com/$confos/
case "$url" in
  "$release_prefix"*) file="$FAKE/releases/${url#"$release_prefix"}" ;;
  "$raw_prefix"*) file="$FAKE/raw/${url#"$raw_prefix"}" ;;
  *) unexpected "$@" ;;
esac
[[ -f "$file" ]] || exit 22
cp "$file" "$out"
EOF
# A fake bundle is the JSON of the flags it verifies for and the sha256 of the signed bytes.
cat >"$work/bin/cosign" <<'EOF'
#!/usr/bin/env bash
unexpected() { echo "cosign $*" >>"$FAKE/unexpected"; exit 3; }
all=("$@")
blob=${all[-1]}
[[ "$1" == verify-blob ]] || unexpected "${all[@]}"
set -- "${all[@]:1:${#all[@]}-2}"
declare -A flag
while (($# >= 2)) && [[ "$1" == --* ]]; do flag[${1#--}]=$2; shift 2; done
(($# == 0)) || unexpected "${all[@]}"
[[ "$(printf '%s\n' "${!flag[@]}" | sort | paste -sd' ')" == "bundle certificate-github-workflow-sha certificate-identity certificate-oidc-issuer" ]] ||
  unexpected "${all[@]}"
echo "verify-blob ${flag[certificate-identity]} ${flag[certificate-oidc-issuer]} ${flag[certificate-github-workflow-sha]}" >>"$FAKE/cosign.log"
jq -e --arg identity "${flag[certificate-identity]}" --arg issuer "${flag[certificate-oidc-issuer]}" \
  --arg workflow_sha "${flag[certificate-github-workflow-sha]}" --arg sha256 "$(sha256sum <"$blob" | cut -d' ' -f1)" \
  '. == {identity: $identity, issuer: $issuer, workflow_sha: $workflow_sha, sha256: $sha256}' "${flag[bundle]}" >/dev/null
EOF
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH"

# publish NAME TAG WORKFLOW_SHA MANIFEST [IDENTITY]: confos release TAG serves MANIFEST, signed at WORKFLOW_SHA.
publish() {
  local name=$1 tag=$2 workflow_sha=$3 manifest=$4 identity=${5:-$(signer "$2")}
  local dir="$FAKE/releases/$tag"
  mkdir -p "$dir"
  cp "$manifest" "$dir/$name.boot-manifest.json"
  jq -cn --arg identity "$identity" --arg issuer "$issuer" --arg workflow_sha "$workflow_sha" --arg sha256 "$(sha_of "$manifest")" \
    '{identity: $identity, issuer: $issuer, workflow_sha: $workflow_sha, sha256: $sha256}' \
    >"$dir/$name.boot-manifest.json.sigstore.json"
}
# checkout REF LINES: kernel/version of confos REF holds LINES.
checkout() {
  mkdir -p "$FAKE/raw/$1/kernel"
  printf '%s\n' "$2" >"$FAKE/raw/$1/kernel/version"
}
# pin NAME SHA256 TAG REF: run the script; stdout and stderr go to $work.
pin() {
  rm -f "$FAKE/cosign.log"
  bash "$script" "$@" >"$work/stdout" 2>"$work/stderr"
}
no_unexpected_calls() { [[ ! -s "$FAKE/unexpected" ]] || fail "unexpected calls: $(cat "$FAKE/unexpected")"; }
# expect_accepted PIN_ARGS...
expect_accepted() {
  pin "$@" || fail "refused $*: $(cat "$work/stderr")"
  no_unexpected_calls
  tests=$((tests + 1))
}
# expect_refusal NEEDLE UNPRINTED PIN_ARGS...: refused naming NEEDLE; UNPRINTED is a manifest value absent from the error.
expect_refusal() {
  local needle=$1 unprinted=$2
  shift 2
  if pin "$@"; then fail "accepted: $*"; fi
  no_unexpected_calls
  grep -qF -- "$needle" "$work/stderr" || fail "expected \"$needle\" in: $(cat "$work/stderr")"
  if [[ -n "$unprinted" ]] && grep -qF -- "$unprinted" "$work/stderr"; then
    fail "the refusal prints manifest bytes: $unprinted"
  fi
  tests=$((tests + 1))
}
cosign_was_asked_for() {
  [[ $(cat "$FAKE/cosign.log") == "verify-blob $(signer "$1") $issuer $2" ]] ||
    fail "cosign was not asked for boot-release.yml at $1 and $2"
}

[[ $(sha_of "$vectors") == "$vectors_sha256" ]] || fail "$vectors does not match its pinned SHA-256"
accepted=$(jq -r '[.cases[] | select(.schema == "boot-manifest.schema.json" and .expected) | .name] | join(" ")' "$vectors")
[[ "$accepted" == "$accepted_spec_cases" ]] || fail "the accepted boot-manifest cases are $accepted, want $accepted_spec_cases"
for case_name in $accepted_spec_cases; do
  jq -c --arg name "$case_name" '.cases[] | select(.name == $name) | .input' "$vectors" >"$work/spec.json"
  read -r name tag ref < <(jq -r '"\(.name) \(.version) \(.source.commit)"' "$work/spec.json")
  publish "$name" "$tag" "$ref" "$work/spec.json"
  if [[ "$name" == boot-worker ]]; then
    checkout "$ref" "LINUX_VERSION=$(jq -r .kernel_version "$work/spec.json")"
  fi
  expect_accepted "$name" "$(sha_of "$work/spec.json")" "$tag" "$ref"
  cosign_was_asked_for "$tag" "$ref"
done

tag=v0.11.0
ref=1111111111111111111111111111111111111111
other_ref=2222222222222222222222222222222222222222
jq -cn --arg tag "$tag" --arg ref "$ref" '{
  schema: "confos.boot-manifest/v1",
  name: "boot-worker",
  version: $tag,
  source: {commit: $ref},
  kernel_version: "6.18.67"
}' >"$work/worker.json"
sha=$(sha_of "$work/worker.json")
checkout "$ref" $'LINUX_VERSION=6.18.67\nLINUX_TARBALL_SHA256=0000000000000000000000000000000000000000000000000000000000000000'
publish boot-worker "$tag" "$ref" "$work/worker.json"
expect_accepted boot-worker "$sha" "$tag" "$ref"
grep -qF "boot-worker pin: $release_base/$tag/boot-worker.boot-manifest.json verified" "$work/stdout" ||
  fail "an accepted pin was not reported"

# refuse_mutant NEEDLE UNPRINTED FILTER: the signed, pinned manifest with FILTER applied is refused.
refuse_mutant() {
  jq -c "$3" "$work/worker.json" >"$work/mutant.json"
  publish boot-worker "$tag" "$ref" "$work/mutant.json"
  expect_refusal "$1" "$2" boot-worker "$(sha_of "$work/mutant.json")" "$tag" "$ref"
}
refuse_mutant "schema is not confos.boot-manifest/v1" boot-manifest/v0 '.schema = "confos.boot-manifest/v0"'
refuse_mutant "name is not boot-worker" "" '.name = "boot-ta"'
refuse_mutant "version is not confos tag $tag" v0.10.9 '.version = "v0.10.9"'
refuse_mutant "source commit is not confos ref $ref" "$other_ref" ".source.commit = \"$other_ref\""
refuse_mutant "kernel_version is not LINUX_VERSION 6.18.67" 6.18.66 '.kernel_version = "6.18.66"'
refuse_mutant "source commit is not confos ref $ref" "" 'del(.source)'

jq -c '.version = "v0.10.9"' "$work/worker.json" >"$work/two-objects.json"
cat "$work/worker.json" >>"$work/two-objects.json"
publish boot-worker "$tag" "$ref" "$work/two-objects.json"
expect_refusal "is not exactly one JSON object" v0.10.9 boot-worker "$(sha_of "$work/two-objects.json")" "$tag" "$ref"

publish boot-worker "$tag" "$ref" "$work/worker.json"
jq -c '.kernel_version = "6.18.66"' "$work/worker.json" >"$work/other.json"
expect_refusal "do not hash to the pinned SHA-256" 6.18.66 boot-worker "$(sha_of "$work/other.json")" "$tag" "$ref"

for identity in \
  "https://github.com/$confos/.github/workflows/boot.yml@refs/tags/$tag" \
  "https://github.com/$confos/.github/workflows/boot-release.yml@refs/heads/main" \
  "$(signer v0.10.0)"; do
  publish boot-worker "$tag" "$ref" "$work/worker.json" "$identity"
  expect_refusal "not signed by confos boot-release.yml at $tag and $ref" "" boot-worker "$sha" "$tag" "$ref"
  cosign_was_asked_for "$tag" "$ref"
done
publish boot-worker "$tag" "$other_ref" "$work/worker.json"
expect_refusal "not signed by confos boot-release.yml at $tag and $ref" "" boot-worker "$sha" "$tag" "$ref"
cosign_was_asked_for "$tag" "$ref"
jq -c '.version = "v0.10.9"' "$work/worker.json" >"$work/signed-elsewhere.json"
publish boot-worker "$tag" "$ref" "$work/signed-elsewhere.json" "$(signer v0.10.9)"
expect_refusal "not signed by confos boot-release.yml at $tag and $ref" v0.10.9 \
  boot-worker "$(sha_of "$work/signed-elsewhere.json")" "$tag" "$ref"

publish boot-worker "$tag" "$ref" "$work/worker.json"
rm "$FAKE/releases/$tag/boot-worker.boot-manifest.json.sigstore.json"
expect_refusal "could not fetch the Sigstore bundle $release_base/$tag/boot-worker.boot-manifest.json.sigstore.json" "" \
  boot-worker "$sha" "$tag" "$ref"
expect_refusal "could not fetch the manifest $release_base/v0.99.0/boot-worker.boot-manifest.json" "" \
  boot-worker "$sha" v0.99.0 "$ref"

# publish_at_commit REF: a signed pin for REF of the built manifest; prints its SHA-256.
publish_at_commit() {
  jq -c --arg ref "$1" '.source.commit = $ref' "$work/worker.json" >"$work/at-commit.json"
  publish boot-worker "$tag" "$1" "$work/at-commit.json"
  sha_of "$work/at-commit.json"
}
# refuse_kernel_version NEEDLE LINES: a signed pin at a commit whose kernel/version holds LINES is refused.
refuse_kernel_version() {
  checkout "$other_ref" "$2"
  expect_refusal "$1" "" boot-worker "$(publish_at_commit "$other_ref")" "$tag" "$other_ref"
}
one_version="does not set one non-empty LINUX_VERSION"
refuse_kernel_version "$one_version" 'LINUX_VERSION='
refuse_kernel_version "$one_version" $'LINUX_VERSION=6.18.67\nLINUX_VERSION=6.18.67'
refuse_kernel_version "$one_version" $'LINUX_VERSION=6.18.67\nLINUX_VERSION='
refuse_kernel_version "$one_version" $'LINUX_VERSION=\nLINUX_VERSION=6.18.67'
refuse_kernel_version "$one_version" '# LINUX_VERSION=6.18.67'
refuse_kernel_version "kernel_version is not LINUX_VERSION -n of confos" 'LINUX_VERSION=-n'
unknown_ref=3333333333333333333333333333333333333333
expect_refusal "could not fetch kernel/version of confos $unknown_ref" "" \
  boot-worker "$(publish_at_commit "$unknown_ref")" "$tag" "$unknown_ref"

# A timeout stub logs each bound the script asks for and applies a 2 s bound instead.
cat >"$work/bin/timeout" <<'EOF'
#!/usr/bin/env bash
echo "$1 $2 $3" >>"$FAKE/bounded.log"
shift 2
exec /usr/bin/timeout --kill-after=1s 2s "$@"
EOF
chmod +x "$work/bin/timeout"
publish boot-worker "$tag" "$ref" "$work/worker.json"
expect_accepted boot-worker "$sha" "$tag" "$ref"
[[ "$(cat "$FAKE/bounded.log")" == "$(printf -- '--kill-after=5s 120s %s\n' curl curl cosign curl)" ]] ||
  fail "a fetch or the signature check is not bounded: $(cat "$FAKE/bounded.log")"
mv "$work/bin/curl" "$work/curl"
printf '#!/usr/bin/env bash\nexec sleep 30\n' >"$work/bin/curl"
chmod +x "$work/bin/curl"
expect_refusal "could not fetch the manifest" "" boot-worker "$sha" "$tag" "$ref"
mv "$work/curl" "$work/bin/curl"
rm "$work/bin/timeout"

refuse_pin() { expect_refusal "$1" "" "${@:2}"; }
refuse_pin "is not boot-ta or boot-worker" boot-gpu "$sha" "$tag" "$ref"
refuse_pin "is not a lowercase 64-hex SHA-256" boot-worker "${sha^^}" "$tag" "$ref"
refuse_pin "is not a release tag" boot-worker "$sha" main "$ref"
refuse_pin "is not a full lowercase 40-hex commit SHA" boot-worker "$sha" "$tag" "${ref:0:12}"
refuse_pin "usage:" boot-worker "$sha" "$tag"

echo "boot-manifest-pin: $tests tests passed"
