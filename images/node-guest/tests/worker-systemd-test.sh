#!/bin/bash
# Boot real systemd with the worker image's host units and check that nothing
# runs before the measured worker document is staged. The test replaces unit
# payloads only; dependency ordering, Requires= failures and the production
# preset are the image's. Driver mode needs Docker; --inside runs only in its
# disposable container.
set -euo pipefail

TESTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [[ "${1:-}" != --inside ]]; then
    command -v docker >/dev/null || { echo "docker required" >&2; exit 2; }
    IMG=c8s-worker-systemd-test
    CTR=c8s-worker-systemd-$$
    docker build -q -t "$IMG" - <<'EOF'
FROM debian:12
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
    systemd systemd-sysv systemd-timesyncd && apt-get clean && rm -rf /var/lib/apt/lists/*
CMD ["/sbin/init"]
EOF
    trap 'docker rm -f "$CTR" >/dev/null 2>&1 || true' EXIT
    docker run -d --privileged --cgroupns=host \
        -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
        --tmpfs /run --tmpfs /run/lock \
        --name "$CTR" "$IMG" >/dev/null
    state=""
    for _ in $(seq 1 30); do
        state=$(docker exec "$CTR" systemctl is-system-running 2>/dev/null || true)
        case "$state" in running|degraded) break ;; esac
        sleep 1
    done
    case "$state" in running|degraded) ;; *) echo "systemd failed to settle: $state" >&2; exit 2 ;; esac
    docker cp "$TESTS_DIR/.." "$CTR":/ngi >/dev/null
    docker exec "$CTR" bash /ngi/tests/worker-systemd-test.sh --inside
    exit 0
fi
[[ $EUID == 0 && $(cat /proc/1/comm) == systemd ]] || { echo "--inside requires disposable root systemd" >&2; exit 2; }
. "$TESTS_DIR/lib.sh"
: "${FAIL?tests/lib.sh must count assertions and summarize must exit on a failure}"

EXTRA=$TESTS_DIR/../worker/mkosi.extra
UNITS=$EXTRA/etc/systemd/system
PRESET=usr/lib/systemd/system-preset/50-worker.preset

# Staging is one unit; a oneshot is a gate that finishes before any pod can
# start; everything else is a host service that must wait for staging. A gate
# that reads the staged document requires staging too. worker-invariants.sh
# holds the image to that split.
mapfile -t BAKED < <(cd "$UNITS" && printf '%s\n' *.service | sort)
STAGED=()
GATES=()
STAGED_GATES=()
for unit in "${BAKED[@]}"; do
    [[ $unit == worker-stage.service ]] && continue
    if grep -qx 'Type=oneshot' "$UNITS/$unit"; then GATES+=("$unit"); else STAGED+=("$unit"); fi
    if grep -qx 'Type=oneshot' "$UNITS/$unit" && grep -qE '^Requires=.*worker-stage[.]service' "$UNITS/$unit"; then
        STAGED_GATES+=("$unit")
    fi
done

worker_gpu_policy=etc/systemd/system/gpu-cc-enforce.service.d/20-worker-policy.conf
install -D -m644 "$EXTRA/$worker_gpu_policy" "/$worker_gpu_policy"
install -D -m644 "$EXTRA/$PRESET" "/$PRESET"
for unit in "${BAKED[@]}"; do
    install -D -m644 "$UNITS/$unit" "/etc/systemd/system/$unit"
done

# These units come from outside the worker profile. Their test payloads wait
# indefinitely and carry systemd's
# default dependencies, as the attester in the measured image does: it starts
# after basic.target, which every service of this image starts after.
for unit in attestation-api apparmor nvidia-cc-ready; do
    install -D -m644 /dev/stdin "/etc/systemd/system/$unit.service" <<EOF
[Unit]
Description=test $unit payload
[Service]
ExecStart=/bin/sleep infinity
[Install]
WantedBy=multi-user.target
EOF
done

# Staging reaches a real disk and a real attester, every gate real hardware,
# and every service below them a real payload. Each is replaced by a file
# switch this test owns.
install -D -m644 /dev/stdin /etc/systemd/system/worker-stage.service.d/90-test-payload.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/bin/sh -c 'test ! -e /run/worker-stage-fail'
EOF
for unit in "${STAGED[@]}"; do
    install -D -m644 /dev/stdin "/etc/systemd/system/$unit.d/90-test-payload.conf" <<'EOF'
[Service]
Type=simple
EnvironmentFile=
ExecStartPre=
ExecStart=
ExecStart=/bin/sleep infinity
ExecStartPost=
ExecStop=
EOF
done
for unit in "${GATES[@]}"; do
    install -D -m644 /dev/stdin "/etc/systemd/system/$unit.d/90-test-payload.conf" <<EOF
[Service]
ExecStart=
ExecStart=/bin/sh -c 'test ! -e /run/gate-fail-$unit'
ExecStop=
EOF
done
systemctl daemon-reload

CASE=units
for unit in "${BAKED[@]}"; do
    ok "$unit under test is the image's" \
        test "$(systemctl show -p FragmentPath --value "$unit")" = "/etc/systemd/system/$unit"
done

CASE=presets
mapfile -t PRESET_UNITS < <(grep -Ev '^[[:space:]]*(#|$)' "$EXTRA/$PRESET" | awk '{print $2}')
ok "the production preset applies" systemctl preset "${PRESET_UNITS[@]}"
enablement() { systemctl is-enabled "$1" 2>/dev/null || true; }
while read -r verb unit; do
    ok "$unit is ${verb}d" test "$(enablement "$unit")" = "${verb}d"
done < <(grep -Ev '^[[:space:]]*(#|$)' "$EXTRA/$PRESET")

# Check the parsed production poweroff policy, then disable it so the failure
# scenarios do not power off the test host.
CASE=staging-policy
ok "staging powers the worker off on failure" \
    test "$(systemctl show -p FailureAction --value worker-stage.service)" = poweroff-force
ok "the GPU gate powers the worker off on failure" \
    test "$(systemctl show -p FailureAction --value gpu-cc-enforce.service)" = poweroff-force
for unit in worker-stage.service "${GATES[@]}"; do
    printf '[Unit]\nFailureAction=none\n' > "/etc/systemd/system/$unit.d/95-test-no-poweroff.conf"
done
systemctl daemon-reload

# The dependencies under test, as systemd parsed them.
contains() { case " $1 " in *" $2 "*) return 0 ;; *) return 1 ;; esac; }
ordered_after() { contains "$(systemctl show -p After --value "$1")" "$2"; }
independent_of() { ! contains "$(systemctl show -p After -p Requires --value "$1" | tr '\n' ' ')" "$2"; }
required_by_the_runtime() { contains "$(systemctl show -p Requires --value containerd.service)" "$1"; }
active() { systemctl is-active --quiet "$1"; }
not_active() { ! active "$1"; }
# no_ordering_cycle: the manager reported no ordering cycle since the journal
# was rotated, which is where it reports one it had to break.
no_ordering_cycle() { ! journalctl -b --no-pager | grep -qiF 'ordering cycle'; }

boot() { systemctl start nvidia-cc-ready.service "${STAGED[@]}"; }
scenario_reset() {
    systemctl stop "${STAGED[@]}" nvidia-cc-ready.service worker-stage.service "${GATES[@]}" >/dev/null 2>&1 || true
    systemctl reset-failed >/dev/null 2>&1 || true
    rm -f /run/worker-stage-fail /run/gate-fail-*
}

CASE=ordering
gpu_requires_stage() { contains "$(systemctl show -p Requires --value gpu-cc-enforce.service)" worker-stage.service; }
gpu_policy_env() { systemctl show -p Environment --value gpu-cc-enforce.service; }
ok "the worker GPU gate requires staging" gpu_requires_stage
ok "the worker GPU gate waits for staging" ordered_after gpu-cc-enforce.service worker-stage.service
ok "the worker GPU gate reads the staged policy" contains "$(gpu_policy_env)" GPU_CC_POLICY_FILE=/run/c8s-node/nvidia-gpu-models.json
for unit in "${STAGED[@]}"; do
    ok "$unit is ordered after staging" ordered_after "$unit" worker-stage.service
done
for unit in "${GATES[@]}"; do
    ok "$unit is ordered before the runtime" ordered_after containerd.service "$unit"
done
for unit in "${STAGED_GATES[@]}"; do
    ok "$unit is ordered after staging" ordered_after "$unit" worker-stage.service
done
ok "the GPU report waits for the GPU gate" ordered_after gpu-ready.service gpu-cc-enforce.service
for unit in containerd.service kubelet.service; do
    ok "$unit does not wait for the GPU report" independent_of "$unit" gpu-ready.service
done
ok "the image cache backing waits for staging" contains "${STAGED_GATES[*]}" containerd-data-disk.service
ok "the runtime requires its root's backing" required_by_the_runtime containerd-data-disk.service

CASE=boot
scenario_reset
ok "the worker boots" boot
ok "GPU Ready ran" active nvidia-cc-ready.service
ok "staging is active" active worker-stage.service
for unit in "${STAGED[@]}"; do ok "$unit active" active "$unit"; done
for unit in "${GATES[@]}"; do
    if required_by_the_runtime "$unit"; then
        ok "$unit active" active "$unit"
    else
        # The models disk mount is only ordered before the runtime; at boot
        # local-fs.target starts it.
        ok "$unit is not pulled in by the runtime" not_active "$unit"
    fi
done

CASE=staging-failure
scenario_reset
: > /run/worker-stage-fail
ok "startup fails visibly" not boot
ok "staging failed" systemctl is-failed --quiet worker-stage.service
ok "the GPU gate stayed down" not_active gpu-cc-enforce.service
ok "GPU Ready stayed down" not_active nvidia-cc-ready.service
for unit in "${STAGED[@]}" "${STAGED_GATES[@]}"; do ok "$unit stayed down" not_active "$unit"; done

CASE=gate-failure
scenario_reset
: > /run/gate-fail-scratch-enforce.service
ok "startup fails visibly" not boot
ok "the gate failed" systemctl is-failed --quiet scratch-enforce.service
ok "the runtime stayed down" not_active containerd.service
ok "the kubelet stayed down" not_active kubelet.service

CASE=gpu-gate-failure
scenario_reset
: > /run/gate-fail-gpu-cc-enforce.service
ok "startup fails visibly" not boot
ok "the GPU gate failed" systemctl is-failed --quiet gpu-cc-enforce.service
ok "GPU Ready stayed down" not_active nvidia-cc-ready.service
ok "the runtime stayed down" not_active containerd.service

# A unit this image orders against the boot's own targets can close a cycle the
# manager then breaks by dropping a job of its choosing, so the worker stages by
# luck. A real boot reports that on the kernel log, which a container does not
# see, so this scenario puts the boot's own targets back in a transaction: every
# unit of the cycle needs a job for the manager to find it.
CASE=ordering-cycle
scenario_reset
systemctl stop attestation-api.service paths.target basic.target multi-user.target >/dev/null 2>&1 || true
journalctl --rotate >/dev/null 2>&1 || true
journalctl --vacuum-time=1s >/dev/null 2>&1 || true
ok "the boot starts" systemctl start multi-user.target
ok "the transaction holds no ordering cycle" no_ordering_cycle
ok "staging is active" active worker-stage.service
for unit in "${STAGED[@]}"; do ok "$unit active" active "$unit"; done

scenario_reset
CASE=pod-gpu-gate
install -D -m644 "$TESTS_DIR/../pod/mkosi.extra/$worker_gpu_policy" "/$worker_gpu_policy"
systemctl daemon-reload
ok "the pod GPU gate does not require worker staging" not gpu_requires_stage
ok "the pod GPU gate does not wait for worker staging" not ordered_after gpu-cc-enforce.service worker-stage.service
ok "the pod GPU gate has no worker policy input" test -z "$(gpu_policy_env)"
: > /run/worker-stage-fail
ok "GPU Ready can start on a pod CVM" systemctl start nvidia-cc-ready.service
ok "the pod GPU gate ran" active gpu-cc-enforce.service
ok "worker staging stayed down" not_active worker-stage.service

summarize "worker host units behind authenticated staging"
