#!/usr/bin/env bash
# Unit tests for the generic offline profile finalizer and C8S_OFFLINE build wiring.
set -euo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
FINALIZE="$REPO/images/offline/mkosi.finalize"
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

make_root() {
    local dir=$1 marker=$2 bind=${3:-"127.0.0.1:8400"}
    mkdir -p "$dir/etc/attestation-api"
    cat >"$dir/etc/attestation-api/config.toml" <<EOF
[server]
bind = "$bind"

[token]
enabled = false

[attestation]
enabled = true
platforms = ["snp", "tdx"]
EOF
    if [ -n "$marker" ]; then
        mkdir -p "$(dirname "$dir/$marker")"
        touch "$dir/$marker"
    fi
}

# 1. TA role gets local_gpu_verification = false.
ta_root="$WORK/ta"
make_root "$ta_root" "etc/systemd/system/ta.service"
BUILDROOT="$ta_root" "$FINALIZE"
grep -qx 'generation = "/run/attestation-api/generation.json"' "$ta_root/etc/attestation-api/config.toml" \
    || fail "ta missing generation path"
grep -qx 'local_gpu_verification = false' "$ta_root/etc/attestation-api/config.toml" \
    || fail "ta must set local_gpu_verification = false"

# 2. Worker role gets local_gpu_verification = true.
worker_root="$WORK/worker"
make_root "$worker_root" "usr/lib/c8s/worker-image"
BUILDROOT="$worker_root" "$FINALIZE"
grep -qx 'generation = "/run/attestation-api/generation.json"' "$worker_root/etc/attestation-api/config.toml" \
    || fail "worker missing generation path"
grep -qx 'local_gpu_verification = true' "$worker_root/etc/attestation-api/config.toml" \
    || fail "worker must set local_gpu_verification = true"

# 3. Refusals: duplicate [verify.site], non-loopback bind, missing or ambiguous role.
! BUILDROOT="$worker_root" "$FINALIZE" 2>/dev/null \
    || fail "must refuse config that already declares [verify.site]"

wide_root="$WORK/wide"
make_root "$wide_root" "usr/lib/c8s/worker-image" "0.0.0.0:8400"
! BUILDROOT="$wide_root" "$FINALIZE" 2>/dev/null \
    || fail "must refuse non-loopback bind"

none_root="$WORK/none"
make_root "$none_root" ""
! BUILDROOT="$none_root" "$FINALIZE" 2>/dev/null \
    || fail "must refuse image with neither TA nor worker marker"

both_root="$WORK/both"
make_root "$both_root" "etc/systemd/system/ta.service"
mkdir -p "$both_root/usr/lib/c8s"
touch "$both_root/usr/lib/c8s/worker-image"
! BUILDROOT="$both_root" "$FINALIZE" 2>/dev/null \
    || fail "must refuse image with both TA and worker markers"

pod_root="$WORK/pod"
make_root "$pod_root" "usr/lib/c8s/worker-image"
touch "$pod_root/usr/lib/c8s/pod-image"
! BUILDROOT="$pod_root" "$FINALIZE" 2>/dev/null || fail "must refuse a worker with the pod overlay"

# 4. Build entrypoints with C8S_OFFLINE=1 vs unset.
confos="$WORK/confos"
mkdir -p "$confos/bin" "$confos/kernel" "$confos/output/kernel/build/linux-fixture"
cat >"$confos/bin/confos" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" > args
EOF
cat >"$confos/bin/confos-fetch-gpu" <<'EOF'
#!/bin/sh
mkdir -p mkosi/base/mkosi.local/mkosi.extra
EOF
cat >"$confos/bin/confos-fetch-attest-gpu" <<'EOF'
#!/bin/sh
touch fetch-attest-gpu.ran
EOF
chmod +x "$confos/bin/confos" "$confos/bin/confos-fetch-gpu" "$confos/bin/confos-fetch-attest-gpu"
printf 'LINUX_VERSION=fixture\n' >"$confos/kernel/version"
cp "$REPO/images/node-guest/kernel/c8s.config" "$confos/output/kernel/build/linux-fixture/.config"
touch "$confos/output/kernel/manifest.json"

C8S_REF=fixture C8S_OFFLINE=1 CONFOS_DIR="$confos" "$REPO/images/ta-guest/build" >/dev/null
grep -qxF -- "$REPO/images/ta-guest/../offline" "$confos/args" || fail "ta offline missing profile-dir"
grep -A1 -x -- '--platform' "$confos/args" | grep -qx both || fail "ta offline must measure both platforms"

C8S_REF=fixture CONFOS_DIR="$confos" "$REPO/images/ta-guest/build" >/dev/null
! grep -qF -- "/offline" "$confos/args" || fail "ta stock must not include offline profile"
awk '$0=="--platform"{getline; if($0!="both") exit 1}' "$confos/args" || fail "ta stock must be both"

for platform in tdx snp; do
    rm -f "$confos/fetch-attest-gpu.ran"
    C8S_REF=fixture C8S_PLATFORM="$platform" C8S_OFFLINE=1 CONFOS_DIR="$confos" "$REPO/images/node-guest/build" >/dev/null
    grep -qxF -- "$REPO/images/node-guest/../offline" "$confos/args" || fail "$platform worker missing offline profile"
    grep -A1 -x -- '--platform' "$confos/args" | grep -qx "$platform" || fail "expected $platform worker measurements"
    [ -f "$confos/fetch-attest-gpu.ran" ] || fail "$platform worker must stage the GPU verifier"
done
! C8S_REF=fixture C8S_PLATFORM=tdx C8S_PROFILE=pod C8S_OFFLINE=1 CONFOS_DIR="$confos" "$REPO/images/node-guest/build" 2>/dev/null \
    || fail "worker offline must refuse pod"
! C8S_REF=fixture C8S_OFFLINE=2 CONFOS_DIR="$confos" "$REPO/images/ta-guest/build" 2>/dev/null \
    || fail "ta must refuse invalid C8S_OFFLINE value"

echo "offline image profile tests passed"
