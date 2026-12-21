#!/usr/bin/env bash
# Offline unit tests for .github/scripts/retag-guest-images.sh using a fake
# oras stub to verify tag ordering, digest pinning, idempotency, bounded waits,
# and fail-closed error handling.

set -euo pipefail

TEST_SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly TEST_SCRIPT_DIR
readonly SCRIPT="$TEST_SCRIPT_DIR/../retag-guest-images.sh"

fail() {
  echo "test-retag-guest-images: $*" >&2
  exit 1
}

work=$(mktemp -d "${TMPDIR:-/tmp}/test-retag-guest-images.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

stubs="$work/stubs"
reg="$work/registry"
mkdir -p "$stubs" "$reg"

cat >"$stubs/oras" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cmd=$1
shift
case "$cmd" in
  resolve)
    ref=$1
    count_file="$REG_DIR/resolve-count"
    count=$(( $(cat "$count_file" 2>/dev/null || echo 0) + 1 ))
    echo "$count" >"$count_file"
    if [ -n "${APPEAR_ON_RESOLVE:-}" ] && [ "$count" -ge "$APPEAR_ON_RESOLVE" ] && [ -f "$REG_DIR/delayed.tsv" ]; then
      cat "$REG_DIR/delayed.tsv" >>"$REG_DIR/tags.tsv"
      rm -f "$REG_DIR/delayed.tsv"
    fi
    if [ -n "${RESOLVE_ERROR_ON:-}" ] && [ "$count" -eq "$RESOLVE_ERROR_ON" ]; then
      echo "Error: 502 Bad Gateway" >&2
      exit 1
    fi
    digest=$(awk -F'\t' -v r="$ref" '$1 == r { d = $2 } END { if (d != "") print d }' "$REG_DIR/tags.tsv" 2>/dev/null || true)
    if [ -z "$digest" ]; then
      echo "Error: ${ref}: not found" >&2
      exit 1
    fi
    printf '%s\n' "$digest"
    ;;
  tag)
    src=$1
    dst_tag=$2
    echo "$src $dst_tag" >>"$REG_DIR/tag-calls.log"
    [ "${TAG_FAIL:-0}" = "0" ] || exit 1
    image="${src%@*}"
    digest="${src#*@}"
    if [ -n "${CORRUPT_DIGEST:-}" ]; then
      digest="$CORRUPT_DIGEST"
    fi
    printf '%s:%s\t%s\n' "$image" "$dst_tag" "$digest" >>"$REG_DIR/tags.tsv"
    ;;
  *)
    echo "unexpected oras subcommand: $cmd" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$stubs/oras"

before="1111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
head="2222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
registry="ghcr.io/confidential-dot-ai/guests"

d_tdx_kv="sha256:0000000000000000000000000000000000000000000000000000000000000001"
d_tdx="sha256:0000000000000000000000000000000000000000000000000000000000000002"
d_snp_kv="sha256:0000000000000000000000000000000000000000000000000000000000000003"
d_snp="sha256:0000000000000000000000000000000000000000000000000000000000000004"
d_ta_kv="sha256:0000000000000000000000000000000000000000000000000000000000000005"
d_ta="sha256:0000000000000000000000000000000000000000000000000000000000000006"

reset_reg() {
  rm -f "$reg/tags.tsv" "$reg/delayed.tsv" "$reg/tag-calls.log" "$reg/resolve-count"
  : >"$reg/tags.tsv"
}

seed_before_all() {
  cat >"$reg/tags.tsv" <<EOF
${registry}/worker:sha-1111111-tdx-kubevirt	${d_tdx_kv}
${registry}/worker:sha-1111111-tdx	${d_tdx}
${registry}/worker:sha-1111111-sev-snp-kubevirt	${d_snp_kv}
${registry}/worker:sha-1111111-sev-snp	${d_snp}
${registry}/trust-authority:sha-1111111-kubevirt	${d_ta_kv}
${registry}/trust-authority:sha-1111111	${d_ta}
EOF
}

tests=0

# Case 1: --worker --ta tags all 6 in exact CDI-first order using @sha256 digests.
reset_reg
seed_before_all
PATH="$stubs:$PATH" REG_DIR="$reg" RETAG_POLL_SECONDS=1 RETAG_WAIT_SECONDS=5 \
  bash "$SCRIPT" --before "$before" --head "$head" --worker --ta >/dev/null
expected=$(cat <<EOF
${registry}/worker@${d_tdx_kv} sha-2222222-tdx-kubevirt
${registry}/worker@${d_tdx} sha-2222222-tdx
${registry}/worker@${d_snp_kv} sha-2222222-sev-snp-kubevirt
${registry}/worker@${d_snp} sha-2222222-sev-snp
${registry}/trust-authority@${d_ta_kv} sha-2222222-kubevirt
${registry}/trust-authority@${d_ta} sha-2222222
EOF
)
actual=$(cat "$reg/tag-calls.log")
[ "$actual" = "$expected" ] || {
  printf 'expected tag calls:\n%s\nactual:\n%s\n' "$expected" "$actual" >&2
  fail "all-6 tag order or digest pinning mismatch"
}
tests=$((tests + 1))

# Case 2: Re-running after all 6 exist is an idempotent no-op.
rm -f "$reg/tag-calls.log"
PATH="$stubs:$PATH" REG_DIR="$reg" RETAG_POLL_SECONDS=1 RETAG_WAIT_SECONDS=5 \
  bash "$SCRIPT" --before "$before" --head "$head" --worker --ta >/dev/null
[ ! -f "$reg/tag-calls.log" ] || fail "rerun retagged already-existing tags"
tests=$((tests + 1))

# Case 3: --worker only touches worker tags (leaves TA untouched).
reset_reg
seed_before_all
PATH="$stubs:$PATH" REG_DIR="$reg" RETAG_POLL_SECONDS=1 RETAG_WAIT_SECONDS=5 \
  bash "$SCRIPT" --before "$before" --head "$head" --worker >/dev/null
[ "$(wc -l <"$reg/tag-calls.log")" -eq 4 ] || fail "--worker should tag 4 refs"
! grep -q "trust-authority" "$reg/tag-calls.log" || fail "--worker touched trust-authority"
tests=$((tests + 1))

# Case 4: --ta only touches TA tags (leaves worker untouched).
reset_reg
seed_before_all
PATH="$stubs:$PATH" REG_DIR="$reg" RETAG_POLL_SECONDS=1 RETAG_WAIT_SECONDS=5 \
  bash "$SCRIPT" --before "$before" --head "$head" --ta >/dev/null
[ "$(wc -l <"$reg/tag-calls.log")" -eq 2 ] || fail "--ta should tag 2 refs"
! grep -q "guests/worker" "$reg/tag-calls.log" || fail "--ta touched worker"
tests=$((tests + 1))

# Case 5: Delayed <before> tags appear during polling -> succeeds once present.
reset_reg
cat >"$reg/delayed.tsv" <<EOF
${registry}/trust-authority:sha-1111111-kubevirt	${d_ta_kv}
${registry}/trust-authority:sha-1111111	${d_ta}
EOF
PATH="$stubs:$PATH" REG_DIR="$reg" APPEAR_ON_RESOLVE=4 RETAG_POLL_SECONDS=1 RETAG_WAIT_SECONDS=5 \
  bash "$SCRIPT" --before "$before" --head "$head" --ta >/dev/null
[ "$(wc -l <"$reg/tag-calls.log")" -eq 2 ] || fail "delayed wait did not tag both TA refs"
tests=$((tests + 1))

# Case 6: Missing <before> tag exceeds bounded wait -> fails closed.
reset_reg
if PATH="$stubs:$PATH" REG_DIR="$reg" RETAG_POLL_SECONDS=1 RETAG_WAIT_SECONDS=1 \
  bash "$SCRIPT" --before "$before" --head "$head" --ta >"$work/out" 2>"$work/err"; then
  fail "missing before tag unexpectedly succeeded"
fi
grep -q "c8s-image-manual.yml" "$work/err" || fail "timeout error missing remediation hint"
tests=$((tests + 1))

# Case 7: Post-tag digest mismatch -> fails closed.
reset_reg
seed_before_all
if PATH="$stubs:$PATH" REG_DIR="$reg" \
  CORRUPT_DIGEST="sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" \
  RETAG_POLL_SECONDS=1 RETAG_WAIT_SECONDS=2 \
  bash "$SCRIPT" --before "$before" --head "$head" --ta >"$work/out" 2>"$work/err"; then
  fail "digest mismatch after tagging unexpectedly succeeded"
fi
grep -q "resolved to" "$work/err" || fail "digest mismatch error not reported"
tests=$((tests + 1))

# Case 8: Concurrent manual publish lands destination tag during first source
# lookup (no wait loop) -> destination digest is preserved without oras tag.
reset_reg
seed_before_all
d_manual_kv="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
d_manual="sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
cat >"$reg/delayed.tsv" <<EOF
${registry}/trust-authority:sha-2222222-kubevirt	${d_manual_kv}
${registry}/trust-authority:sha-2222222	${d_manual}
EOF
PATH="$stubs:$PATH" REG_DIR="$reg" APPEAR_ON_RESOLVE=2 RETAG_POLL_SECONDS=1 RETAG_WAIT_SECONDS=5 \
  bash "$SCRIPT" --before "$before" --head "$head" --ta >/dev/null
[ ! -f "$reg/tag-calls.log" ] || fail "concurrent destination tag was overwritten: $(cat "$reg/tag-calls.log")"
grep -Fq "${registry}/trust-authority:sha-2222222-kubevirt	${d_manual_kv}" "$reg/tags.tsv" || fail "manual kubevirt digest lost"
grep -Fq "${registry}/trust-authority:sha-2222222	${d_manual}" "$reg/tags.tsv" || fail "manual oras digest lost"
tests=$((tests + 1))

# Case 8b: Transient registry error during destination check fails closed
# without overwriting or calling oras tag.
reset_reg
seed_before_all
if PATH="$stubs:$PATH" REG_DIR="$reg" RESOLVE_ERROR_ON=1 RETAG_POLL_SECONDS=1 RETAG_WAIT_SECONDS=5 \
  bash "$SCRIPT" --before "$before" --head "$head" --ta >"$work/out" 2>"$work/err"; then
  fail "transient destination resolve error unexpectedly succeeded"
fi
[ ! -f "$reg/tag-calls.log" ] || fail "oras tag ran after transient destination resolve error"
grep -q "refusing to overwrite" "$work/err" || fail "missing fail-closed message on transient resolve error"
tests=$((tests + 1))

# Case 9: Invalid / zero / identical SHAs or missing target flags -> fail closed.
for bad_args in \
  "--before 0000000000000000000000000000000000000000 --head $head --ta" \
  "--before short --head $head --ta" \
  "--before $before --head $before --ta" \
  "--before $before --head $head"; do
  # shellcheck disable=SC2086 # Intentional word splitting of test argv vectors.
  if PATH="$stubs:$PATH" REG_DIR="$reg" bash "$SCRIPT" $bad_args >/dev/null 2>&1; then
    fail "invalid args ($bad_args) unexpectedly succeeded"
  fi
  tests=$((tests + 1))
done

echo "$tests retag-guest-images tests passed"
