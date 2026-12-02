#!/usr/bin/env bash
# Worker image invariants, run by `make test-node-guest-image-invariants`:
# the kernel fragment, the boot gates, the programs the image bakes and the
# staging dependency of every host unit. Each refusal names the rule it
# breaks, as [rule], and worker-invariants-test.sh mutates one input per rule.
#
# The measured runtime wrapper's identity is checked in Go, where the
# wrapper's compiled path and the containerd drop-in parse
# (images/node-guest/worker/profile_test.go).
#
# PROFILE_EXTRA is the profile's baked tree, read in place: every file below
# is one the image carries.
#
# CONFOS_DIR names the pinned confidential-os-builder checkout the image
# builds with; the fragment is compared against that tree's gpu fragment.
set -euo pipefail

IMAGE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CONFOS_DIR=${CONFOS_DIR:-$(cd "$IMAGE_DIR/../.." && pwd)/confos}
FRAGMENT=$IMAGE_DIR/kernel/c8s.config
SNAPSHOT=$IMAGE_DIR/kernel/config-x86_64-c8s.snapshot

# The boot gates: each is a oneshot containerd waits for, and each either
# powers the worker off or is a no-op. The GPU gate alone requires staging,
# through worker-stage.service's own unit. Every other host unit the image
# bakes must name staging in its Requires= and After=, so a new exemption is
# an edit here.
BOOT_GATES=(apparmor-enforce.service c8s-modules-latch.service
            scratch-enforce.service gpu-cc-enforce.service
            containerd-data-disk.service models-disk.service)
# The unit that writes the generation the worker document pins. The
# attestation-api loads it when it starts, and staging requires the
# attestation-api, so this unit runs before both.
GENERATION_STAGE=generation-stage.service
# The programs the image bakes: its own boot gates. The build stages the
# pinned runtime binaries beside them.
BAKED_PROGRAMS=(apparmor-enforce.sh containerd-data-disk.sh gpu-cc-enforce.sh
                models-disk.sh scratch-enforce.sh worker-stage.sh)

# fail RULE MESSAGE
fail() { echo "::error::[$1] $2"; exit 1; }
# holds LIST ITEM — ITEM is one of the space-separated words of LIST.
holds() { case " $1 " in *" $2 "*) return 0 ;; *) return 1 ;; esac; }
# effective_lines FILE — the kernel settings FILE states, as a sorted set.
effective_lines() { grep -E '^CONFIG_|^# CONFIG_.* is not set$' "$1" | sort -u; }

[ -f "$CONFOS_DIR/kernel/gpu.config" ] \
    || fail confos-checkout "CONFOS_DIR=$CONFOS_DIR is no confos checkout"

PROFILE_EXTRA=$IMAGE_DIR/worker/mkosi.extra

# Only one --kernel-config-fragment is accepted per build, so the C8s
# fragment duplicates confos's gpu lines verbatim. Catch drift when
# gpu.config changes under the pinned checkout.
missing=$(comm -23 <(effective_lines "$CONFOS_DIR/kernel/gpu.config") <(effective_lines "$FRAGMENT"))
if [ -n "$missing" ]; then
  echo "::error::[gpu-fragment] ${FRAGMENT##*/} must state every setting of $CONFOS_DIR/kernel/gpu.config; missing:"
  echo "$missing"
  exit 1
fi

# gpu-cc-enforce attests every GPU once per boot, which covers every GPU only
# while the host cannot hot-add PCI devices (#669). The fragment line is the
# load-bearing control: confos fails the build when the resolved .config
# contradicts it. The snapshot leg is a second check only, because confos
# rewrites the snapshot on every build and does not fail when it is stale.
for config in "$FRAGMENT" "$SNAPSHOT"; do
  grep -qFx '# CONFIG_HOTPLUG_PCI is not set' "$config" \
      || fail pci-hotplug "${config##*/} must keep '# CONFIG_HOTPLUG_PCI is not set': gpu-cc-enforce runs only at boot"
  # Without -q, grep prints the offending lines above the error.
  if grep -E '^CONFIG_HOTPLUG_PCI[A-Z0-9_]*=[ym]$' "$config"; then
    fail pci-hotplug "${config##*/} enables the PCI hotplug symbols printed above; gpu-cc-enforce would miss a hot-added GPU"
  fi
done

# fsVerityFile provenance needs FS_IOC_MEASURE_VERITY and read-time
# verification; without fs-verity every such rule fails closed.
for config in "$FRAGMENT" "$SNAPSHOT"; do
  grep -qFx 'CONFIG_FS_VERITY=y' "$config" \
      || fail fs-verity "${config##*/} must set CONFIG_FS_VERITY=y: fsVerityFile mount rules need it"
done

# The fragment compiles modules in (confos's gpu fragment needs them), which
# the base kernel does not, so confos's 99-kspp-hardening.conf omits
# kernel.modules_disabled and the image latches the key itself.
latch=$PROFILE_EXTRA/etc/systemd/system/c8s-modules-latch.service
preset=$PROFILE_EXTRA/usr/lib/systemd/system-preset/50-worker.preset
grep -qF 'kernel.modules_disabled=1' "$latch" \
    || fail modules-latch "c8s-modules-latch.service must set kernel.modules_disabled=1: the gpu fragment compiles modules in"
grep -qx 'enable c8s-modules-latch.service' "$preset" \
    || fail modules-latch "${preset##*/} must enable c8s-modules-latch.service; an unenabled latch never runs"

# gpu-cc-enforce.sh builds and reads attestation-api's JSON with jq. The
# confos base does not carry it, and without it every GPU worker powers
# itself off at boot while CPU workers, which skip the gate, still join.
grep -qx '    jq' "$IMAGE_DIR/worker/mkosi.conf" \
    || fail gate-tools "worker/mkosi.conf must install jq: gpu-cc-enforce.sh needs it and the base image does not carry it"

# The apparmor package's own 10-apparmor.conf turns the unconfined
# restriction on, which stacks every RuntimeDefault container's profile with
# unconfined. The image's drop-in turns it off and the boot gate refuses to
# start the runtime otherwise, so a dropped drop-in, or a later sysctl.d file
# setting the key again, would surface only as a worker powering itself off at
# first boot.
key=kernel.apparmor_restrict_unprivileged_unconfined
dropin=$PROFILE_EXTRA/etc/sysctl.d/20-apparmor.conf
grep -qE "^$key *= *0$" "$dropin" \
    || fail apparmor-sysctl "${dropin##*/} must set $key = 0; apparmor-enforce.sh refuses to boot the worker without it"
grep -qF "/proc/sys/${key//.//}" "$PROFILE_EXTRA/usr/local/bin/apparmor-enforce.sh" \
    || fail apparmor-sysctl "apparmor-enforce.sh must assert /proc/sys/${key//.//}; the drop-in and the gate move together"
# sysctl.d applies files by basename order across every directory, so any
# later (or same-named) basename that sets the key wins over the drop-in.
later=$(find "$PROFILE_EXTRA" "$CONFOS_DIR/mkosi" -path '*/sysctl.d/*.conf' \
          -exec grep -lE "^$key *=" {} + 2>/dev/null \
        | awk -F/ -v name="${dropin##*/}" -v self="$dropin" '$NF >= name && $0 != self' || true)
if [ -n "$later" ]; then
  echo "::error::[apparmor-sysctl-order] these sysctl.d files sort after ${dropin##*/} and set $key, overriding the drop-in:"
  echo "$later"
  exit 1
fi

# A runtime or shim of the image's own would give containerd a handler that
# reaches no wrapper.
while IFS= read -r program; do
  holds "${BAKED_PROGRAMS[*]}" "${program##*/}" \
      || fail baked-program "the worker image bakes ${program#"$IMAGE_DIR/worker/"}, which is no boot gate of its own; only the measured wrapper may serve ordinary pods"
done < <(find "$PROFILE_EXTRA" -type f \( -path '*/bin/*' -o -path '*/sbin/*' -o -name 'containerd-shim-*' \))

# The image's own programs hold no shellcheck warning: a quoting or test
# mistake in a boot gate powers the worker off.
shellcheck -S warning "$PROFILE_EXTRA"/usr/local/bin/*.sh \
    || fail baked-program-lint "shellcheck refuses a program the worker image bakes (above)"

# A host service holding node secrets must not run before the measured worker
# document is staged: Requires= propagates a staging failure and After=
# orders it. Only the boot gates run earlier.
units=$PROFILE_EXTRA/etc/systemd/system
containerd=$units/containerd.service
containerd_waits_for=$(sed -n 's/^\(Requires\|After\)=//p' "$containerd" | tr '\n' ' ')
for gate in "${BOOT_GATES[@]}"; do
  holds "$containerd_waits_for" "$gate" \
      || fail boot-gate "containerd.service must wait for the boot gate $gate"
  holds "$(sed -n 's/^Before=//p' "$units/$gate" | tr '\n' ' ')" containerd.service \
      || fail boot-gate "the boot gate $gate must order itself before containerd.service, the unit it gates"
  grep -qx 'Type=oneshot' "$units/$gate" \
      || fail boot-gate "containerd.service waits for the boot gate $gate to finish, so it must be a oneshot"
done
# The GPU gate verifies each GPU under the generation the staged document
# pins, so it runs only after staging succeeded. The pod image runs the same
# gate unit without worker staging, so the edges are worker-stage.service's.
if ! grep -qx 'Before=gpu-cc-enforce.service' "$units/worker-stage.service" \
   || ! grep -qx 'RequiredBy=gpu-cc-enforce.service' "$units/worker-stage.service" \
   || ! grep -qx 'enable worker-stage.service' "$preset"; then
  fail gpu-gate-after-staging "gpu-cc-enforce.service must require and start after worker-stage.service: Before= and RequiredBy= in worker-stage.service, enabled by ${preset##*/}"
fi

generation_stage=$units/$GENERATION_STAGE
grep -qx 'Before=attestation-api.service' "$generation_stage" \
    || fail generation-stage-order "$GENERATION_STAGE must order itself before attestation-api.service, which loads the generation when it starts"
if ! grep -qx 'RequiredBy=attestation-api.service' "$generation_stage" \
   || ! grep -qx "enable $GENERATION_STAGE" "$preset"; then
  fail generation-stage-required "attestation-api.service must require $GENERATION_STAGE: RequiredBy= in the unit, enabled by ${preset##*/}"
fi
if ! grep -qx 'Type=oneshot' "$generation_stage" \
   || ! grep -qx 'RemainAfterExit=yes' "$generation_stage"; then
  fail generation-stage-once "$GENERATION_STAGE must run once in a boot: a restarted attestation-api loads the generation it loaded first"
fi
grep -qx 'FailureAction=poweroff-force' "$generation_stage" \
    || fail generation-stage-poweroff "$GENERATION_STAGE must power the worker off when it cannot read the worker document"
if ! grep -qx 'NoNewPrivileges=yes' "$generation_stage" \
   || ! grep -qx 'CapabilityBoundingSet=' "$generation_stage"; then
  fail generation-stage-privileges "$GENERATION_STAGE reads a document nothing has proven yet, so it must hold no capability and gain none"
fi
grep -qx 'ExecStart=/usr/local/bin/c8s worker stage-generation --document=/run/confai/operator-pubkey' "$generation_stage" \
    || fail generation-stage-document "$GENERATION_STAGE must stage the generation of /run/confai/operator-pubkey, the worker document staging proves"
grep -qF 'grep -qw stage-generation <<<"$("$C8S" worker --help)"' "$IMAGE_DIR/worker/mkosi.sync" \
    || fail generation-stage-command "worker/mkosi.sync must refuse a c8s binary without the command $GENERATION_STAGE runs"

baked_units=""
for unit in "$units"/*; do
  name=${unit##*/}
  baked_units="$baked_units $name"
  case "$name" in
    *.service) ;;
    *) fail unit-kind "the worker image bakes the $name unit, which this gate's staging rule does not cover" ;;
  esac
  if [ "$name" = worker-stage.service ]; then
    grep -qx 'FailureAction=poweroff-force' "$unit" \
        || fail staging-poweroff "$name must power the worker off when staging fails"
    continue
  fi
  if holds "${BOOT_GATES[*]}" "$name" || [ "$name" = "$GENERATION_STAGE" ]; then
    continue
  fi
  if ! grep -qE '^Requires=.*worker-stage[.]service' "$unit" \
     || ! grep -qE '^After=.*worker-stage[.]service' "$unit"; then
    fail staging-dependency "$name must require and start after worker-stage.service"
  fi
done
for required in worker-stage.service containerd.service kubelet.service attest-proxy.service; do
  holds "$baked_units" "$required" \
      || fail baked-units "the worker image must bake $required"
done

echo "all worker image invariants hold"
