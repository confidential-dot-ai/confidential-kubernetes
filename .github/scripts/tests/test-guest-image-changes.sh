#!/usr/bin/env bash
# Offline unit tests for .github/scripts/guest-image-changes.sh (both classify
# and resolve-before, using synthetic git fixtures and fake gh/oras stubs).

set -euo pipefail

TEST_SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly TEST_SCRIPT_DIR
ROOT=$(cd -- "$TEST_SCRIPT_DIR/../../.." && pwd)
readonly ROOT
readonly SCRIPT="$TEST_SCRIPT_DIR/../guest-image-changes.sh"

fail() {
  echo "test-guest-image-changes: $*" >&2
  exit 1
}

test_dir=$(mktemp -d "${TMPDIR:-/tmp}/test-guest-image-changes.XXXXXXXX")
trap 'rm -rf "$test_dir"' EXIT
base_manifest="$test_dir/base.json"
current_manifest="$test_dir/current.json"
changed_paths="$test_dir/changed-paths"
tests=0

reset_case() {
  cp "$ROOT/.github/build-pins.json" "$base_manifest"
  cp "$base_manifest" "$current_manifest"
  : >"$changed_paths"
}

set_paths() {
  : >"$changed_paths"
  local path
  for path in "$@"; do
    printf '%s\0' "$path" >>"$changed_paths"
  done
}

expect_classify() {
  local desc=$1 want_worker=$2 want_ta=$3 release_tag=${4:-} actual expected
  if [ -n "$release_tag" ]; then
    actual=$(bash "$SCRIPT" classify "$current_manifest" "$base_manifest" "$changed_paths" "$release_tag")
  else
    actual=$(bash "$SCRIPT" classify "$current_manifest" "$base_manifest" "$changed_paths")
  fi
  expected=$(printf 'worker=%s\nta=%s' "$want_worker" "$want_ta")
  [ "$actual" = "$expected" ] || {
    printf 'CASE: %s\nexpected:\n%s\nactual:\n%s\n' "$desc" "$expected" "$actual" >&2
    fail "$desc"
  }
  tests=$((tests + 1))
}

# --- classify: docs-only, test-only, unrelated paths ---

reset_case
set_paths test/conformance/steps/go.mod
expect_classify "workspace sub-module go.mod affects MVS for build/c8s" true true

reset_case
set_paths docs/development.md README.md CHANGELOG.md \
  images/node-guest/README.md images/ta-guest/README.md cmd/armtls-mesh/README.md
expect_classify "docs-only changes" false false

reset_case
set_paths cmd/c8s/main_test.go \
  internal/cmds/ta/ta_image_test.go \
  internal/cmds/getcert/testdata/sample.pem \
  images/node-guest/worker/profile_test.go \
  images/node-guest/tests/immutable-root-test.sh \
  images/node-guest/tools/containerdcheck/main.go \
  test/workflows/workflow_test.go \
  test/integration/run.sh
expect_classify "test-only and testdata-only changes" false false

reset_case
set_paths images/node-guest/pod/mkosi.conf \
  images/node-guest/pod/mkosi.extra/usr/local/bin/pod-stage.sh \
  .github/workflows/ci.yml \
  .github/workflows/node-guest-image-lint.yml \
  .github/workflows/c8s-image-manual.yml \
  cmd/ta/Dockerfile \
  cmd/ta-kata/Dockerfile \
  cmd/get-cert/Dockerfile
expect_classify "unrelated workflows, pod profile and non-baked component Dockerfiles" false false

# --- classify: worker-only changes ---

for path in \
  images/node-guest/worker/mkosi.conf \
  images/node-guest/worker/mkosi.sync \
  images/node-guest/worker/mkosi.extra/usr/share/doc/README.md \
  images/node-guest/kernel/c8s.config \
  images/node-guest/build \
  cmd/nri-image-policy/Dockerfile \
  cmd/armtls-mesh/Dockerfile \
  cmd/volumed/Dockerfile; do
  reset_case
  set_paths "$path"
  expect_classify "worker-only: $path" true false
done

# --- classify: ta-only changes ---

for path in \
  images/ta-guest/build \
  images/ta-guest/ta/mkosi.conf \
  images/ta-guest/ta/mkosi.sync \
  images/ta-guest/ta/mkosi.finalize \
  images/ta-guest/ta/mkosi.extra/etc/systemd/system/ta.service \
  images/ta-guest/ta/mkosi.extra/usr/share/doc/README.md; do
  reset_case
  set_paths "$path"
  expect_classify "ta-only: $path" false true
done

# --- classify: shared Go, embedded files, charts, and build workflows ---

for path in \
  cmd/c8s/main.go \
  cmd/c8s/Dockerfile \
  pkg/armtls/ca.go \
  api/v1alpha1/types.go \
  internal/cmds/ta/cmd.go \
  internal/helmchart/chart.go \
  go.mod \
  go.sum \
  Makefile \
  charts/worker/files/static-pods/kube-proxy.yaml \
  charts/lib/files/router-nginx/nginx.conf \
  charts/worker/README.md \
  images/node-guest/worker/embed.go \
  images/node-guest/worker/image-policy.yaml.in \
  .github/workflows/c8s-image.yml \
  .github/workflows/c8s-image-publish.yml \
  .github/workflows/docker.yml \
  .github/scripts/host-deps.sh \
  .github/scripts/pin-manifest.sh \
  .github/scripts/guest-image-changes.sh \
  .github/scripts/retag-guest-images.sh \
  .github/actions/setup-mkosi/action.yml; do
  reset_case
  set_paths "$path"
  expect_classify "shared: $path" true true
done

# --- classify: pin bumps ---

reset_case
jq '.builds["node-image"].confos_ref = "1111111111111111111111111111111111111111"' \
  "$base_manifest" >"$current_manifest"
set_paths .github/build-pins.json
expect_classify "pin bump: confos_ref" true true

reset_case
jq '.builds["node-image"].mkosi_ref = "2222222222222222222222222222222222222222"' \
  "$base_manifest" >"$current_manifest"
set_paths .github/build-pins.json
expect_classify "pin bump: mkosi_ref" true true

reset_case
jq '.builds["node-image"].attestation_rs_ref = "3333333333333333333333333333333333333333"' \
  "$base_manifest" >"$current_manifest"
set_paths .github/build-pins.json
expect_classify "pin bump: attestation_rs_ref only" true false

reset_case
jq '.builds["node-image"].attestation_api_digest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"' \
  "$base_manifest" >"$current_manifest"
set_paths .github/build-pins.json
expect_classify "pin bump: attestation_api_digest" true true

reset_case
jq '.builds["node-image"].confos_tag = "v9.9.9" | .builds["node-image"].attestation_rs_tag = "v9.9.9"' \
  "$base_manifest" >"$current_manifest"
set_paths .github/build-pins.json
expect_classify "pin bump: human-readable tags only" false false

# --- classify: releases always force full build ---

reset_case
set_paths docs/development.md
expect_classify "release push forces full build on docs-only diff" true true v1.2.3

reset_case
set_paths docs/development.md
if bash "$SCRIPT" classify "$current_manifest" "$base_manifest" "$changed_paths" "not-a-tag" >/dev/null 2>&1; then
  fail "invalid release tag unexpectedly succeeded"
fi
tests=$((tests + 1))

reset_case
printf 'not-json\n' >"$current_manifest"
if bash "$SCRIPT" classify "$current_manifest" "$base_manifest" "$changed_paths" >/dev/null 2>&1; then
  fail "malformed current manifest unexpectedly succeeded"
fi
tests=$((tests + 1))

# --- resolve-before: git fixtures + fake gh & oras ---

repo="$test_dir/repo"
stubs="$test_dir/stubs"
state="$test_dir/state"
mkdir -p "$repo" "$stubs" "$state"

export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME="Test"
export GIT_AUTHOR_EMAIL="test@example.invalid"
export GIT_COMMITTER_NAME="Test"
export GIT_COMMITTER_EMAIL="test@example.invalid"

git -C "$repo" init -q -b main
mkdir -p "$repo/.github"
cp "$ROOT/.github/build-pins.json" "$repo/.github/build-pins.json"
git -C "$repo" add -A
git -C "$repo" -c commit.gpgsign=false commit -qm "c1"
c1=$(git -C "$repo" rev-parse HEAD)

echo "doc 2" >"$repo/README.md"
git -C "$repo" add -A
git -C "$repo" -c commit.gpgsign=false commit -qm "c2"
c2=$(git -C "$repo" rev-parse HEAD)

echo "doc 3" >"$repo/README.md"
git -C "$repo" add -A
git -C "$repo" -c commit.gpgsign=false commit -qm "c3"
c3=$(git -C "$repo" rev-parse HEAD)

cat >"$stubs/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[ "${GH_FAIL:-0}" = "0" ] || exit 1
endpoint=$2
jq_expr=""
shift 2
while (($# > 0)); do
  case "$1" in
    --jq) jq_expr=$2; shift 2 ;;
    *) shift ;;
  esac
done
case "$endpoint" in
  *docker.yml/runs*event=workflow_dispatch*) body=$(cat "$STATE_DIR/manual-docker-runs.json") ;;
  *docker.yml/runs*) body=$(cat "$STATE_DIR/docker-runs.json") ;;
  *c8s-image-publish.yml/runs*) body=$(cat "$STATE_DIR/guest-runs.json") ;;
  *c8s-image-manual.yml/runs*) body=$(cat "$STATE_DIR/manual-runs.json") ;;
  *) echo "unexpected gh api endpoint: $endpoint" >&2; exit 1 ;;
esac
if [ -n "$jq_expr" ]; then
  jq -r "$jq_expr" <<<"$body"
else
  printf '%s\n' "$body"
fi
EOF
chmod +x "$stubs/gh"

cat >"$stubs/oras" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[ "$1" = "resolve" ] || exit 1
ref=$2
if grep -Fxq "$ref" "$STATE_DIR/oras-tags.txt" 2>/dev/null; then
  printf 'sha256:%064x\n' 1
  exit 0
fi
exit 1
EOF
chmod +x "$stubs/oras"

populate_tags() {
  local short=$1
  for entry in \
    "worker:-tdx-kubevirt" \
    "worker:-tdx" \
    "worker:-sev-snp-kubevirt" \
    "worker:-sev-snp" \
    "trust-authority:-kubevirt" \
    "trust-authority:"; do
    echo "ghcr.io/confidential-dot-ai/guests/${entry%%:*}:sha-${short}${entry#*:}" >>"$state/oras-tags.txt"
  done
}

run_resolve_before() {
  local want=$1 desc=$2
  shift 2
  local actual
  actual=$(cd "$repo" && env PATH="$stubs:$PATH" STATE_DIR="$state" "$@" \
    bash "$SCRIPT" resolve-before "owner/repo" "$c3")
  [ "$actual" = "before=$want" ] || {
    printf 'CASE: %s\nexpected: before=%s\nactual:   %s\n' "$desc" "$want" "$actual" >&2
    fail "$desc"
  }
  tests=$((tests + 1))
}

base_epoch=$(date -u -d "2026-12-21T10:00:00Z" +%s)
now_plus_60=$((base_epoch + 60))
now_plus_1200=$((base_epoch + 1200))

# Default: no manual override dispatches.
cat >"$state/manual-runs.json" <<'EOF'
{"workflow_runs":[]}
EOF
cat >"$state/manual-docker-runs.json" <<'EOF'
{"workflow_runs":[]}
EOF

# Case 1: Normal 1-commit push — c2 automatic publish succeeded and all 6 tags exist in GHCR.
: >"$state/oras-tags.txt"
populate_tags "${c2:0:7}"
cat >"$state/docker-runs.json" <<EOF
{"workflow_runs":[{"run_number":10,"head_sha":"$c2","status":"completed","conclusion":"success","updated_at":"2026-12-21T10:00:00Z"}]}
EOF
cat >"$state/guest-runs.json" <<EOF
{"workflow_runs":[
  {"id":999,"run_number":20,"status":"in_progress","created_at":"2026-12-21T10:15:00Z","display_title":"c8s-image BUILDS (main push $c3)"},
  {"id":998,"run_number":19,"status":"completed","conclusion":"success","created_at":"2026-12-21T10:01:00Z","display_title":"c8s-image BUILDS (main push $c2)"}
]}
EOF
run_resolve_before "$c2" "parent published with all 6 tags" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"

echo '{"workflow_runs":[{"run_number":10,"head_sha":"'"$c2"'","status":"completed","conclusion":"success","updated_at":"2026-12-21T10:02:00Z"}]}' >"$state/docker-runs.json"
run_resolve_before "" "Docker rerun newer than published guest" GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"

# Case 1b: Manual override run after c2's automatic publish -> skips c2 and falls back to c1.
populate_tags "${c1:0:7}"
cat >"$state/docker-runs.json" <<EOF
{"workflow_runs":[
  {"run_number":9,"head_sha":"$c1","status":"completed","conclusion":"success","updated_at":"2026-12-21T09:00:00Z"},
  {"run_number":10,"head_sha":"$c2","status":"completed","conclusion":"success","updated_at":"2026-12-21T10:00:00Z"}
]}
EOF
cat >"$state/guest-runs.json" <<EOF
{"workflow_runs":[
  {"id":999,"run_number":20,"status":"in_progress","created_at":"2026-12-21T10:15:00Z","display_title":"c8s-image BUILDS (main push $c3)"},
  {"id":998,"run_number":19,"status":"completed","conclusion":"success","created_at":"2026-12-21T10:01:00Z","display_title":"c8s-image BUILDS (main push $c2)"},
  {"id":996,"run_number":18,"status":"completed","conclusion":"success","created_at":"2026-12-21T09:01:00Z","display_title":"c8s-image BUILDS (main push $c1)"}
]}
EOF
cat >"$state/manual-runs.json" <<'EOF'
{"workflow_runs":[{"id":500,"status":"completed","conclusion":"success","updated_at":"2026-12-21T10:05:00Z"}]}
EOF
run_resolve_before "" "manual override after automatic publishes fails closed to empty before" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"
cat >"$state/manual-runs.json" <<'EOF'
{"workflow_runs":[{"id":501,"status":"completed","conclusion":"failure","updated_at":"2026-12-21T10:05:00Z"}]}
EOF
run_resolve_before "" "failed manual override (partial fail-fast:false push) fails closed" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"
cat >"$state/manual-runs.json" <<'EOF'
{"workflow_runs":[{"id":502,"status":"completed","conclusion":"cancelled","updated_at":"2026-12-21T10:05:00Z"}]}
EOF
run_resolve_before "" "cancelled manual override (partial fail-fast:false push) fails closed" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"
cat >"$state/manual-runs.json" <<'EOF'
{"workflow_runs":[{"id":500,"status":"completed","conclusion":"success","updated_at":"2026-12-21T09:30:00Z"}]}
EOF
run_resolve_before "$c2" "older manual run before c2's automatic publish does not block c2" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"
cat >"$state/manual-runs.json" <<'EOF'
{"workflow_runs":[]}
EOF
cat >"$state/manual-docker-runs.json" <<'EOF'
{"workflow_runs":[{"id":503,"status":"completed","conclusion":"success","updated_at":"2026-12-21T10:05:00Z"}]}
EOF
run_resolve_before "" "manual docker.yml dispatch after automatic publishes fails closed" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"
cat >"$state/manual-docker-runs.json" <<'EOF'
{"workflow_runs":[]}
EOF

# Case 2: Rapid push — c2 tags not yet published, c2's own publish run (id 998) active.
: >"$state/oras-tags.txt"
cat >"$state/guest-runs.json" <<EOF
{"workflow_runs":[
  {"id":999,"run_number":20,"status":"in_progress","created_at":"2026-12-21T10:15:00Z","display_title":"c8s-image BUILDS (main push $c3)"},
  {"id":998,"run_number":19,"status":"in_progress","created_at":"2026-12-21T10:01:00Z","display_title":"c8s-image BUILDS (main push $c2)"}
]}
EOF
run_resolve_before "$c2" "candidate's own publish run in progress" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"

# Case 2a: Pre-existing tags on GHCR (e.g. earlier manual override) while c2's
# automatic publish is still in progress -> skip c2 so retag never copies them.
populate_tags "${c2:0:7}"
populate_tags "${c1:0:7}"
cat >"$state/guest-runs.json" <<EOF
{"workflow_runs":[
  {"id":999,"run_number":20,"status":"in_progress","created_at":"2026-12-21T10:15:00Z","display_title":"c8s-image BUILDS (main push $c3)"},
  {"id":998,"run_number":19,"status":"in_progress","created_at":"2026-12-21T10:01:00Z","display_title":"c8s-image BUILDS (main push $c2)"},
  {"id":996,"run_number":18,"status":"completed","conclusion":"success","created_at":"2026-12-21T09:01:00Z","display_title":"c8s-image BUILDS (main push $c1)"}
]}
EOF
run_resolve_before "$c1" "pre-existing tags with unfinished automatic publish skips candidate" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"

# Case 2b: Fork/PR skipped run whose branch name contains c2 does NOT match c2 -> skips to c1.
: >"$state/oras-tags.txt"
populate_tags "${c1:0:7}"
cat >"$state/guest-runs.json" <<EOF
{"workflow_runs":[
  {"id":999,"run_number":20,"status":"in_progress","created_at":"2026-12-21T10:15:00Z","display_title":"c8s-image BUILDS (main push $c3)"},
  {"id":997,"run_number":21,"status":"in_progress","created_at":"2026-12-21T10:10:00Z","display_title":"c8s-image skipped (pull_request on $c2, not a main push)"},
  {"id":996,"run_number":18,"status":"completed","conclusion":"success","created_at":"2026-12-21T09:01:00Z","display_title":"c8s-image BUILDS (main push $c1)"}
]}
EOF
run_resolve_before "$c1" "fork/PR run naming candidate SHA does not select dead parent" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"

# Case 2c: c2's own publish run failed within grace window -> skips c2 immediately to c1.
cat >"$state/guest-runs.json" <<EOF
{"workflow_runs":[
  {"id":999,"run_number":20,"status":"in_progress","created_at":"2026-12-21T10:15:00Z","display_title":"c8s-image BUILDS (main push $c3)"},
  {"id":998,"run_number":19,"status":"completed","conclusion":"failure","created_at":"2026-12-21T10:00:10Z","display_title":"c8s-image BUILDS (main push $c2)"},
  {"id":996,"run_number":18,"status":"completed","conclusion":"success","created_at":"2026-12-21T09:01:00Z","display_title":"c8s-image BUILDS (main push $c1)"}
]}
EOF
run_resolve_before "$c1" "failed candidate publish run skips immediately even inside grace window" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_60"

# Case 3: c2 tags absent, no publish run for c2 yet, Docker completed 60s ago (< grace 300s).
: >"$state/oras-tags.txt"
cat >"$state/guest-runs.json" <<EOF
{"workflow_runs":[{"id":999,"run_number":20,"status":"in_progress","created_at":"2026-12-21T10:15:00Z","display_title":"c8s-image BUILDS (main push $c3)"}]}
EOF
run_resolve_before "$c2" "within Docker completion grace window" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_60"

# Case 4: c2 tags absent, no sibling active, Docker completed 20m ago -> dead c2 skipped, falls back to published c1!
: >"$state/oras-tags.txt"
populate_tags "${c1:0:7}"
cat >"$state/guest-runs.json" <<EOF
{"workflow_runs":[
  {"id":999,"run_number":20,"status":"in_progress","created_at":"2026-12-21T10:15:00Z","display_title":"c8s-image BUILDS (main push $c3)"},
  {"id":996,"run_number":18,"status":"completed","conclusion":"success","created_at":"2026-12-21T09:01:00Z","display_title":"c8s-image BUILDS (main push $c1)"}
]}
EOF
run_resolve_before "$c1" "dead parent skipped in favor of earlier published ancestor" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"

# Case 5: Multi-commit rebase push — c2 had no Docker run, c1 had published Docker + guest tags.
: >"$state/oras-tags.txt"
populate_tags "${c1:0:7}"
cat >"$state/docker-runs.json" <<EOF
{"workflow_runs":[{"run_number":9,"head_sha":"$c1","status":"completed","conclusion":"success","updated_at":"2026-12-21T09:00:00Z"}]}
EOF
run_resolve_before "$c1" "multi-commit push skips intermediate commit without Docker run" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"

# Case 6: c2's Docker run failed -> skipped, falls back to c1.
cat >"$state/docker-runs.json" <<EOF
{"workflow_runs":[
  {"run_number":9,"head_sha":"$c1","status":"completed","conclusion":"success","updated_at":"2026-12-21T09:00:00Z"},
  {"run_number":10,"head_sha":"$c2","status":"completed","conclusion":"failure","updated_at":"2026-12-21T10:00:00Z"}
]}
EOF
run_resolve_before "$c1" "failed Docker parent skipped in favor of earlier ancestor" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"

# Case 7: No ancestor has published tags and no active publish -> fail closed (empty before).
: >"$state/oras-tags.txt"
run_resolve_before "" "no published ancestor fails closed to empty before" \
  GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"

# Case 8: gh API failure -> fail closed (empty before).
run_resolve_before "" "gh api failure fails closed to empty before" \
  GH_FAIL=1 GITHUB_RUN_ID=999 GUEST_BEFORE_NOW_EPOCH="$now_plus_1200"

# Case 9: Initial commit with no parent -> empty before.
git -C "$repo" checkout -q "$c1"
actual=$(cd "$repo" && env PATH="$stubs:$PATH" STATE_DIR="$state" \
  bash "$SCRIPT" resolve-before "owner/repo" "$c1")
[ "$actual" = "before=" ] || fail "initial commit expected before=, got $actual"
tests=$((tests + 1))

# Case 10: Moving a baked TA file into docs or worker via `git mv` with
# `--no-renames` emits both source and destination so TA is marked changed.
git -C "$repo" checkout -q "$c3"
mkdir -p "$repo/images/ta-guest/ta/mkosi.extra/etc/chrony" "$repo/docs" "$repo/images/node-guest/worker"
printf 'server time.example iburst\n' >"$repo/images/ta-guest/ta/mkosi.extra/etc/chrony/chrony.conf"
git -C "$repo" add -A
git -C "$repo" -c commit.gpgsign=false commit -qm "add ta chrony"
base_mv=$(git -C "$repo" rev-parse HEAD)

git -C "$repo" mv images/ta-guest/ta/mkosi.extra/etc/chrony/chrony.conf docs/chrony.conf
git -C "$repo" -c commit.gpgsign=false commit -qm "move ta chrony to docs"
reset_case
git -C "$repo" diff --no-renames --name-only -z "$base_mv" HEAD -- >"$changed_paths"
actual=$(bash "$SCRIPT" classify "$current_manifest" "$base_manifest" "$changed_paths")
[ "$actual" = $'worker=false\nta=true' ] || fail "git mv TA->docs with --no-renames got $actual"
tests=$((tests + 1))

git -C "$repo" reset --hard -q "$base_mv"
git -C "$repo" mv images/ta-guest/ta/mkosi.extra/etc/chrony/chrony.conf images/node-guest/worker/chrony.conf
git -C "$repo" -c commit.gpgsign=false commit -qm "move ta chrony to worker"
reset_case
git -C "$repo" diff --no-renames --name-only -z "$base_mv" HEAD -- >"$changed_paths"
actual=$(bash "$SCRIPT" classify "$current_manifest" "$base_manifest" "$changed_paths")
[ "$actual" = $'worker=true\nta=true' ] || fail "git mv TA->worker with --no-renames got $actual"
tests=$((tests + 1))

echo "$tests guest-image-changes tests passed"
