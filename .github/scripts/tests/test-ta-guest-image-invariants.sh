#!/usr/bin/env bash
# Exercise the production gate against copied inputs; the pinned confos
# checkout and images/node-guest stay read-only.
set -euo pipefail
test_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(cd "$test_dir/../../.." && pwd)
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
mkdir -p "$fixture/.github" "$fixture/confos/mkosi/initrd/mkosi.extra" \
         "$fixture/images/node-guest/worker"
cp -a "$repo_dir/images/ta-guest" "$repo_dir/images/offline" "$fixture/images/"
cp -a "$repo_dir/.github/scripts" "$fixture/.github/"
cp "$(cd "$repo_dir/confos" && pwd -P)/mkosi/initrd/mkosi.extra/init" \
   "$fixture/confos/mkosi/initrd/mkosi.extra/init"
mkdir -p "$fixture/confos/kernel"
cp "$repo_dir/confos/kernel/config-x86_64.snapshot" "$fixture/confos/kernel/"
cp "$repo_dir/images/node-guest/worker/mkosi.finalize" "$fixture/images/node-guest/worker/"
pristine="$fixture/pristine"
mkdir "$pristine"
cp -a "$fixture/images" "$fixture/confos" "$pristine/"
tests=0

fail() { echo "FAIL: $*" >&2; exit 1; }
run_gate() {
  (cd "$fixture" && bash .github/scripts/ta-guest-image-invariants.sh) \
    >"$fixture/output" 2>&1
}
# Each mutation runs in the fixture, then the inputs are restored.
rejects() {
  local name=$1 expected=$2 mutation=$3
  (cd "$fixture" && "$mutation")
  if run_gate; then fail "$name was accepted"; fi
  grep -Fq "$expected" "$fixture/output" || {
    cat "$fixture/output"
    fail "$name failed for an unrelated reason"
  }
  rm -rf "$fixture/images" "$fixture/confos"
  cp -a "$pristine/images" "$pristine/confos" "$fixture/"
  tests=$((tests + 1))
}

add_interactive_profile() {
  sed -i 's|--profile ta|--profile ta --profile ssh|' images/ta-guest/build
}
forward_arguments() {
  printf '%s\n' '    "$@"' >> images/ta-guest/build
}
rename_profile_dir() {
  # shellcheck disable=SC2016 # Literal sed pattern, not an expansion.
  sed -i 's|--profile-dir "$IMAGE_DIR/ta"|--profile-dir "$IMAGE_DIR/trust-root"|' \
    images/ta-guest/build
}
add_second_service() {
  install -m 0644 /dev/null \
    images/ta-guest/ta/mkosi.extra/etc/systemd/system/rke2-agent.service
}
add_package_on_the_chrony_line() {
  sed -i 's|^    chrony$|    chrony openssh-server|' images/ta-guest/ta/mkosi.conf
}
add_package_line() {
  sed -i 's|^    chrony$|    chrony\n    # comment\n    openssh-server|' images/ta-guest/ta/mkosi.conf
}
add_package_after_a_blank_line() {
  sed -i 's|^    chrony$|    chrony\n\n    openssh-server|' images/ta-guest/ta/mkosi.conf
}
add_package_with_spaced_key() {
  echo 'Packages = openssh-server' >> images/ta-guest/ta/mkosi.conf
}
add_conf_drop_in() {
  mkdir images/ta-guest/ta/mkosi.conf.d
  printf '[Content]\nPackages=openssh-server\n' > images/ta-guest/ta/mkosi.conf.d/10-extra.conf
}
enable_another_service() {
  echo 'enable ssh.service' \
    >> images/ta-guest/ta/mkosi.extra/usr/lib/systemd/system-preset/50-ta.preset
}
leave_chrony_disabled() {
  sed -i '/^enable chrony.service$/d' \
    images/ta-guest/ta/mkosi.extra/usr/lib/systemd/system-preset/50-ta.preset
}
widen_attester_bind() {
  sed -i 's|127.0.0.1:8400|0.0.0.0:8400|g' images/ta-guest/ta/mkosi.finalize
}
persist_allowlist_store() {
  sed -i 's|--allowlist-db=/run/ta/|--allowlist-db=/var/lib/ta/|' \
    images/ta-guest/ta/mkosi.extra/etc/systemd/system/ta.service
}
stage_another_files_generation() {
  sed -i 's|--config=/run/confai/operator-pubkey|--config=/run/confai/generation|' \
    images/ta-guest/ta/mkosi.extra/etc/systemd/system/generation-stage.service
}
stage_the_generation_after_the_attester() {
  sed -i '/^Before=attestation-api.service$/d' \
    images/ta-guest/ta/mkosi.extra/etc/systemd/system/generation-stage.service
}
start_the_attester_without_its_generation() {
  sed -i '/^RequiredBy=attestation-api.service$/d' \
    images/ta-guest/ta/mkosi.extra/etc/systemd/system/generation-stage.service
}
leave_generation_staging_disabled() {
  sed -i '/^enable generation-stage.service$/d' \
    images/ta-guest/ta/mkosi.extra/usr/lib/systemd/system-preset/50-ta.preset
}
stage_the_generation_at_each_attester_start() {
  sed -i '/^RemainAfterExit=yes$/d' \
    images/ta-guest/ta/mkosi.extra/etc/systemd/system/generation-stage.service
}
keep_generation_staging_running_after_its_write() {
  sed -i 's/^Type=oneshot$/Type=simple/' \
    images/ta-guest/ta/mkosi.extra/etc/systemd/system/generation-stage.service
}
keep_capabilities_while_staging_the_generation() {
  sed -i '/^CapabilityBoundingSet=$/d' \
    images/ta-guest/ta/mkosi.extra/etc/systemd/system/generation-stage.service
}
gain_privileges_while_staging_the_generation() {
  sed -i '/^NoNewPrivileges=yes$/d' \
    images/ta-guest/ta/mkosi.extra/etc/systemd/system/generation-stage.service
}
bake_a_binary_without_the_staging_command() {
  sed -i '/grep -qw stage-generation/,/^fi$/d' images/ta-guest/ta/mkosi.sync
}
rename_staged_launch_file() {
  sed -i 's|/sysroot/run/confai/operator-pubkey|/sysroot/run/confai/launch-file|g' \
    confos/mkosi/initrd/mkosi.extra/init
}
enable_cloud_init() {
  rm images/ta-guest/ta/mkosi.extra/etc/cloud/cloud-init.disabled
}
rewrite_snp_report_data() {
  sed -i 's|^KernelCommandLine=.*|KernelCommandLine=quiet|' \
    images/ta-guest/ta/mkosi.conf
}
pin_a_separate_attester() {
  sed -i 's|^ATTESTATION_API_DIGEST=.*|ATTESTATION_API_DIGEST=sha256:5e6f31cf0f4a90ff347f37f5274437545ef12a7a5e6f31cf0f4a90ff347f37f5|' \
    images/ta-guest/build
}
stage_the_tag_instead() {
  # Resolve a tag on build day instead of staging the pinned digest.
  # shellcheck disable=SC2016 # Literal sed pattern, not an expansion.
  sed -i 's|"\$ATTESTATION_API_DIGEST"|"$(resolve_published ghcr.io/confidential-dot-ai/attestation-api sha-c52cd8e)"|' \
    images/ta-guest/ta/mkosi.sync
}
drop_the_kernel_fragment() {
  sed -i '/--kernel-config-fragment/d' images/ta-guest/build
}
add_a_second_kernel_fragment() {
  # shellcheck disable=SC2016 # Literal sed pattern, not an expansion.
  sed -i 's|^\(    --kernel-config-fragment "$IMAGE_DIR/kernel/ta.config" \\\)$|\1\n    --kernel-config-fragment "$IMAGE_DIR/kernel/dev.config" \\|' \
    images/ta-guest/build
}
enable_another_kernel_symbol() {
  echo 'CONFIG_VIRTIO_FS=y' >> images/ta-guest/kernel/ta.config
}
enable_vsock_diag() {
  sed -i 's|^# CONFIG_VSOCKETS_DIAG is not set$|CONFIG_VSOCKETS_DIAG=y|' \
    images/ta-guest/kernel/ta.config
}
resolve_another_symbol() {
  sed -i 's|^# CONFIG_VIRTIO_BALLOON is not set$|CONFIG_VIRTIO_BALLOON=y|' \
    images/ta-guest/kernel/config-x86_64-ta.snapshot
}
resolve_without_vsock() {
  sed -i 's|^CONFIG_VIRTIO_VSOCKETS=y$|# CONFIG_VIRTIO_VSOCKETS is not set|' \
    images/ta-guest/kernel/config-x86_64-ta.snapshot
}
drift_from_the_bare_kernel() {
  echo 'CONFIG_EXAMPLE_NEW_SYMBOL=y' >> confos/kernel/config-x86_64.snapshot
}
add_package_to_offline_profile() {
  printf '[Content]\nPackages=openssh-server\n' >> images/offline/mkosi.conf
}

if ! run_gate; then
  cat "$fixture/output"
  fail "the production images/ta-guest was rejected"
fi
tests=$((tests + 1))

rejects "an interactive profile in the composition" \
  "must enable the attest and ta profiles in that order" add_interactive_profile
rejects "arguments forwarded to confos build" \
  "must not forward extra arguments" forward_arguments
rejects "a profile dir under another name" \
  "must stage a profile dir named ta" rename_profile_dir
rejects "an extra service in the image" \
  "may install c8s-time-sources.service, generation-stage.service and ta.service only" add_second_service
rejects "a second package on the chrony line" \
  "may add only chrony" add_package_on_the_chrony_line
rejects "a second package on its own line" \
  "may add only chrony" add_package_line
rejects "a second package after a blank line" \
  "may add only chrony" add_package_after_a_blank_line
rejects "a second package under a spaced Packages key" \
  "may add only chrony" add_package_with_spaced_key
rejects "a mkosi.conf.d drop-in" \
  "mkosi.conf.d must not exist" add_conf_drop_in
rejects "another enabled service" \
  "must enable exactly c8s-time-sources.path, chrony.service, generation-stage.service and ta.service" enable_another_service
rejects "chrony left disabled" \
  "must enable exactly c8s-time-sources.path, chrony.service, generation-stage.service and ta.service" leave_chrony_disabled
rejects "generation staging left disabled" \
  "must enable exactly c8s-time-sources.path, chrony.service, generation-stage.service and ta.service" leave_generation_staging_disabled
rejects "a generation staged from another file than the launch file" \
  "must stage the generation of the staged launch file" stage_another_files_generation
rejects "a generation staged after the attester started" \
  "must require and start after" stage_the_generation_after_the_attester
rejects "an attester that starts without its generation staged" \
  "must require and start after" start_the_attester_without_its_generation
rejects "a generation staged again when the attester restarts" \
  "must run once in a boot" stage_the_generation_at_each_attester_start
rejects "generation staging that outlives its one write" \
  "must run once in a boot" keep_generation_staging_running_after_its_write
rejects "generation staging that keeps root's capabilities" \
  "must hold no capability and gain none" keep_capabilities_while_staging_the_generation
rejects "generation staging that may gain privileges" \
  "must hold no capability and gain none" gain_privileges_while_staging_the_generation
rejects "a build that bakes a c8s binary without the staging command" \
  "must refuse a c8s binary without the command" bake_a_binary_without_the_staging_command
rejects "a host-reachable attester" \
  "byte-identical to images/node-guest/worker/mkosi.finalize" widen_attester_bind
rejects "an allowlist store outside the runtime directory" \
  "must keep the allowlist store in RuntimeDirectory=ta" persist_allowlist_store
rejects "a renamed staged launch file" \
  "confos initrd no longer stages the launch file" rename_staged_launch_file
rejects "cloud-init left enabled" \
  "cloud-init would run in the Trust Authority VM" enable_cloud_init
rejects "a kernel that rewrites the SNP report data" \
  "must put snp_measurement_registers=off" rewrite_snp_report_data
rejects "an attester pinned apart from the node images" \
  "must flow from images/ta-guest/build" pin_a_separate_attester
rejects "an attester staged from a tag instead of the pinned digest" \
  "must flow from images/ta-guest/build" stage_the_tag_instead
rejects "a build without the kernel fragment" \
  "must pass exactly one kernel fragment" drop_the_kernel_fragment
rejects "a second kernel fragment" \
  "must pass exactly one kernel fragment" add_a_second_kernel_fragment
rejects "a fragment enabling more than vsock" \
  "may set the vsock symbols only" enable_another_kernel_symbol
rejects "a fragment enabling vsock diagnostics" \
  "may set the vsock symbols only" enable_vsock_diag
rejects "a resolved kernel with another symbol on" \
  "plus vsock and nothing else" resolve_another_symbol
rejects "a resolved kernel without virtio vsock" \
  "plus vsock and nothing else" resolve_without_vsock
rejects "a snapshot stale against confos's bare kernel" \
  "plus vsock and nothing else" drift_from_the_bare_kernel
rejects "a package added to the offline profile" \
  "must add no packages" add_package_to_offline_profile

echo "$tests ta-image invariant assertions passed"
