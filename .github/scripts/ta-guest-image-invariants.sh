#!/usr/bin/env bash
# images/ta-guest invariants gate, run by the node-guest-image-lint workflow.
# Runs from the repo root against the pinned confos checkout at ./confos.

# shellcheck disable=SC2016 # Single quotes hold literal match strings.
set -euo pipefail

image=images/ta-guest
build="$image/build"
profile="$image/ta"
unit="$profile/mkosi.extra/etc/systemd/system/ta.service"
generation_stage="$profile/mkosi.extra/etc/systemd/system/generation-stage.service"
preset="$profile/mkosi.extra/usr/lib/systemd/system-preset/50-ta.preset"
finalize="$profile/mkosi.finalize"
worker_finalize=images/node-guest/worker/mkosi.finalize
staged=/run/confai/operator-pubkey

# The composition is confos's base + attest and this profile, in that order.
# A container runtime and the kubelet reach an image only through the worker
# profile, an interactive shell only through ssh or dev, and forwarded
# arguments would let a caller this gate never sees add any of them.
mapfile -t profiles < <(grep -oE -- '--profile [a-z0-9-]+' "$build" | awk '{print $2}')
if [ "${profiles[*]}" != "attest ta" ]; then
  echo "::error::$build must enable the attest and ta profiles in that order, got: ${profiles[*]:-none}"
  exit 1
fi
mapfile -t profile_dirs < <(grep -oE -- '--profile-dir "[^"]+"' "$build" | cut -d'"' -f2)
if [[ "${profile_dirs[*]}" != '$IMAGE_DIR/../offline $IMAGE_DIR/ta' ]]; then
  echo "::error::$build must stage a profile dir named ta, plus the optional generic offline profile; got: ${profile_dirs[*]}"
  exit 1
fi
offline_profile=images/offline
if [ -e "$offline_profile/mkosi.conf.d" ] || grep -qE '^[[:space:]]*Packages[[:space:]]*=' "$offline_profile/mkosi.conf"; then
  echo "::error::$offline_profile must add no packages beyond the base, attest and ta profiles"
  exit 1
fi
if [ ! -x "$offline_profile/mkosi.finalize" ]; then
  echo "::error::$offline_profile/mkosi.finalize must be executable"
  exit 1
fi
if grep -qF -- '"$@"' "$build"; then
  echo "::error::$build must not forward extra arguments to confos build; the composition is fixed"
  exit 1
fi

# The kernel is confos's bare kernel plus vsock, the one interface the host
# collateral cache needs, and nothing else: one fragment, setting exactly the
# vsock symbols, whose committed resolved config differs from confos's bare
# snapshot by exactly the vsock lines. confos rewrites the snapshot on every
# build, so a confos pin or fragment change that resolves to anything more
# shows up here as a diff to review.
fragment="$image/kernel/ta.config"
snapshot="$image/kernel/config-x86_64-ta.snapshot"
bare=confos/kernel/config-x86_64.snapshot
fragments=$({ grep -oE -- '--kernel-config-fragment [^ ]+' "$build" || true; } | awk '{print $2}' | tr '\n' ' ')
if [ "$fragments" != '"$IMAGE_DIR/kernel/ta.config" ' ]; then
  echo "::error::$build must pass exactly one kernel fragment, \$IMAGE_DIR/kernel/ta.config, got: ${fragments:-none}"
  exit 1
fi
symbols=$({ grep -E '^(CONFIG_|# CONFIG_[A-Z0-9_]+ is not set$)' "$fragment" || true; } | LC_ALL=C sort | tr '\n' ';')
if [ "$symbols" != '# CONFIG_VSOCKETS_DIAG is not set;# CONFIG_VSOCKETS_LOOPBACK is not set;CONFIG_VIRTIO_VSOCKETS=y;CONFIG_VSOCKETS=y;' ]; then
  echo "::error::$fragment may set the vsock symbols only (VSOCKETS and VIRTIO_VSOCKETS on, VSOCKETS_DIAG and VSOCKETS_LOOPBACK off), got: ${symbols:-none}"
  exit 1
fi
if [ ! -f "$snapshot" ] || [ ! -f "$bare" ]; then
  echo "::error::$snapshot and confos's $bare must both exist; the gate compares the Trust Authority kernel with confos's bare one"
  exit 1
fi
removed=$(LC_ALL=C comm -23 <(LC_ALL=C sort "$bare") <(LC_ALL=C sort "$snapshot") | tr '\n' ';')
added=$(LC_ALL=C comm -13 <(LC_ALL=C sort "$bare") <(LC_ALL=C sort "$snapshot") | tr '\n' ';')
if [ "$removed" != '# CONFIG_VSOCKETS is not set;' ] \
   || [ "$added" != '# CONFIG_VHOST_VSOCK is not set;# CONFIG_VSOCKETS_DIAG is not set;# CONFIG_VSOCKETS_LOOPBACK is not set;CONFIG_VIRTIO_VSOCKETS=y;CONFIG_VIRTIO_VSOCKETS_COMMON=y;CONFIG_VSOCKETS=y;' ]; then
  echo "::error::$snapshot must be confos's bare kernel config plus vsock and nothing else; rebuild the image at the pinned confos and commit the snapshot it writes. Removed: ${removed:-none} Added: ${added:-none}"
  exit 1
fi

# The Trust Authority is one static binary. The profile adds one package,
# chrony, because every leaf's validity is stamped from this VM's clock, and
# enables no unit beyond chrony, the path unit restarting it on its fallback
# sources, the unit that stages its generation and the Trust Authority:
# everything else would be attack surface on the trust root's VM. mkosi reads
# every
# whitespace- or comma-separated field of a Packages= line and its continuation
# lines, across blank and comment lines, as a package, so the gate does too.
# It reads mkosi.conf only, so the profile may carry no drop-in directory.
if [ -e "$profile/mkosi.conf.d" ]; then
  echo "::error::$profile/mkosi.conf.d must not exist; the gate reads the profile's packages from $profile/mkosi.conf only"
  exit 1
fi
packages=$(awk '
  {
    if (/^Packages[[:space:]]*=/) { on = 1; sub(/^Packages[[:space:]]*=/, "") }
    else if (/^[^[:space:]#]/) on = 0
    if (!on || /^[[:space:]]*#/) next
    gsub(/,/, " ")
    for (i = 1; i <= NF; i++) print $i
  }
' "$profile/mkosi.conf" | sort | tr '\n' ' ')
if [ "$packages" != "chrony " ]; then
  echo "::error::$profile/mkosi.conf may add only chrony beyond the base and attest profiles, got: ${packages:-none}"
  exit 1
fi
# confos's SNP kernel replaces a report's REPORT_DATA with its
# measurement-register commitment, which the pinned attestation-rs refuses:
# without this flag every SNP self-report fails and the Trust Authority never listens.
if ! grep -qE '^KernelCommandLine=.*snp_measurement_registers=off' "$profile/mkosi.conf"; then
  echo "::error::$profile/mkosi.conf must put snp_measurement_registers=off on the kernel command line"
  exit 1
fi
units=$(find "$profile/mkosi.extra" -name '*.service' -printf '%f\n' | sort | tr '\n' ' ')
if [ "$units" != "c8s-time-sources.service generation-stage.service ta.service " ]; then
  echo "::error::$profile/mkosi.extra may install c8s-time-sources.service, generation-stage.service and ta.service only, got: ${units:-none}"
  exit 1
fi
enabled=$(awk '$1 == "enable"' "$preset" | sort | tr '\n' ' ')
if [ "$enabled" != "enable c8s-time-sources.path enable chrony.service enable generation-stage.service enable ta.service " ]; then
  echo "::error::$preset must enable exactly c8s-time-sources.path, chrony.service, generation-stage.service and ta.service, got: ${enabled:-none}"
  exit 1
fi
if ! grep -qF -- '"$STAGE_DIR/usr/local/bin/c8s"' "$profile/mkosi.sync"; then
  echo "::error::$profile/mkosi.sync must stage the c8s binary at /usr/local/bin/c8s, the path ta.service runs"
  exit 1
fi
# The published tag is resolved once and every blob is fetched by that
# digest, so a tag that moves mid-build cannot swap the measured bytes.
for required in 'oras manifest fetch --descriptor' '${repo}@${digest}'; do
  if ! grep -qF -- "$required" "$profile/mkosi.sync"; then
    echo "::error::$profile/mkosi.sync must resolve each published image to a digest and fetch its blobs by digest (missing: $required)"
    exit 1
  fi
done

# One verifier version for every VM in the cluster: the attester is the
# attestation-api image .github/build-pins.json pins by digest for the node
# images' attestation-rs release, staged after the one the attest profile pins
# and fetched by that digest, not by whatever a tag names on build day.
if ! grep -qF '.github/build-pins.json' "$build" \
   || ! grep -qF 'attestation_api_digest' "$build" \
   || ! grep -qF -- '--sync-input "attestation-api-digest=' "$build" \
   || ! grep -qF 'sync_input attestation-api-digest' "$profile/mkosi.sync" \
   || ! grep -qF -- '"$ATTESTATION_API_DIGEST"' "$profile/mkosi.sync"; then
  echo "::error::the attestation-api digest must flow from $build (read from .github/build-pins.json) into $profile/mkosi.sync and be what it stages; the Trust Authority must not verify with another attestation-api than the nodes"
  exit 1
fi
if ! grep -qF -- '"$STAGE_DIR/usr/local/bin/attestation-api"' "$profile/mkosi.sync"; then
  echo "::error::$profile/mkosi.sync must stage that attestation-api at /usr/local/bin/attestation-api, the path attestation-api.service runs"
  exit 1
fi

# The image disables cloud-init and bakes no seed, so the host cannot hand
# the VM a configuration the measurement does not cover.
if [ ! -f "$profile/mkosi.extra/etc/cloud/cloud-init.disabled" ]; then
  echo "::error::$profile/mkosi.extra/etc/cloud/cloud-init.disabled is missing; cloud-init would run in the Trust Authority VM"
  exit 1
fi
if grep -q -- '--cloud-init' "$build"; then
  echo "::error::$build bakes a cloud-init seed; the Trust Authority image disables cloud-init instead"
  exit 1
fi

# A host-reachable arbitrary-REPORTDATA API would let the host borrow this
# VM's attestation for its own keys. confos copies each profile dir into its
# own tree, which rejects a link out of it, so both images carry the same
# finalize hook rather than sharing one file.
if [ ! -x "$finalize" ] || ! cmp -s "$finalize" "$worker_finalize"; then
  echo "::error::$finalize must be executable and byte-identical to $worker_finalize, whose content the worker gate checks"
  exit 1
fi
if ! grep -qF -- '--attestation-api-url=http://127.0.0.1:8400' "$unit"; then
  echo "::error::$unit must reach the attester on the loopback bind $finalize forces"
  exit 1
fi

# The Trust Authority config is the VM's launch file: the confos initrd stages it from
# the opkeydata disk only after binding it to the platform identity.
if ! grep -qxF "ConditionPathExists=$staged" "$unit"; then
  echo "::error::$unit must gate on the staged launch file ($staged)"
  exit 1
fi
if ! grep -qF -- "--config=$staged" "$unit"; then
  echo "::error::$unit must read the Trust Authority config from the staged launch file ($staged)"
  exit 1
fi
if ! grep -qF "cp /opkey/pubkey /sysroot$staged" confos/mkosi/initrd/mkosi.extra/init; then
  echo "::error::confos initrd no longer stages the launch file at $staged; ta.service reads that path — update both together"
  exit 1
fi
if ! grep -qE '^Requires=.*attestation-api[.]service' "$unit" \
   || ! grep -qE '^After=.*attestation-api[.]service' "$unit"; then
  echo "::error::$unit must require the local attester: the boot self-check verifies the config against a fresh report"
  exit 1
fi

# An offline cluster's attester loads its generation when it starts, so the
# launch file's generation is written first, once in a boot. The preset check
# above enables the unit, which creates the attester's .requires link.
if ! grep -qxF "ConditionPathExists=$staged" "$generation_stage" \
   || ! grep -qF -- "c8s ta stage-generation --config=$staged" "$generation_stage"; then
  echo "::error::$generation_stage must stage the generation of the staged launch file ($staged), the file $unit runs on"
  exit 1
fi
if ! grep -qxF 'Before=attestation-api.service' "$generation_stage" \
   || ! grep -qxF 'RequiredBy=attestation-api.service' "$generation_stage"; then
  echo "::error::the local attester must require and start after $generation_stage: it loads the generation when it starts"
  exit 1
fi
if ! grep -qxF 'Type=oneshot' "$generation_stage" \
   || ! grep -qxF 'RemainAfterExit=yes' "$generation_stage"; then
  echo "::error::$generation_stage must run once in a boot: a restarted attester loads the generation it loaded first"
  exit 1
fi
if ! grep -qxF 'NoNewPrivileges=yes' "$generation_stage" \
   || ! grep -qxF 'CapabilityBoundingSet=' "$generation_stage"; then
  echo "::error::$generation_stage reads a launch file nothing has proven yet, so it must hold no capability and gain none"
  exit 1
fi
if ! grep -qF 'grep -qw stage-generation <<<"$("$STAGE_DIR/usr/local/bin/c8s" ta --help)"' "$profile/mkosi.sync"; then
  echo "::error::$profile/mkosi.sync must refuse a c8s binary without the command $generation_stage runs"
  exit 1
fi

# The allowlist store and the mesh CA last one boot: the store sits in the
# unit's runtime directory, which systemd creates on tmpfs and removes again.
if ! grep -qxF 'RuntimeDirectory=ta' "$unit" \
   || ! grep -qF -- '--allowlist-db=/run/ta/' "$unit"; then
  echo "::error::$unit must keep the allowlist store in RuntimeDirectory=ta"
  exit 1
fi
if ! grep -qxF 'Restart=on-failure' "$unit" || ! grep -qxF 'StartLimitIntervalSec=0' "$unit"; then
  echo "::error::$unit must restart on failure without a start limit: the route to AMD or Intel can appear minutes after boot"
  exit 1
fi

echo "all images/ta-guest invariants hold"
