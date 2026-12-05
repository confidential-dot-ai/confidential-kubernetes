#!/bin/sh
# gpu-cc-enforce: refuse to bring up a node CVM unless every passed-through
# NVIDIA GPU is in confidential-compute (CC) mode, not in devtools mode, in
# the NVLE multi-GPU mode when there is more than one, and its attestation
# verifies.
#
# Runs before nvidia-cc-ready flips the CC Ready state, which is NVIDIA's
# intended sequence: a GPU becomes usable for CUDA only after a verifier
# accepted its SPDM evidence. confos's nvidia-cc-ready never fails and sets
# Ready unconditionally, so the unit running this script is RequiredBy it
# (and by containerd), and the unit's FailureAction powers the VM off.
#
# Attestation goes through the node's own baked attestation-api: POST
# /attest with a fresh nonce and nvidia_gpu=true, then POST /verify on the
# result with the GPU bundle required. attestation-api delegates signature
# and measurement checks to NRAS and applies its device policy (secure boot
# on, debug off, measurements matched, nonce bound). The verdict comes from
# inside the same measured CVM, so it is a self-check: it gates Ready state
# and node start but does not reach relying parties (README: known gaps).
#
# GPU_CC_POLICY_FILE, set on a worker, names the staged nvidiaGPUModels list
# of the launch-bound worker document: JSON null when the document omits it,
# else an array of raw NVIDIA hwmodel strings. Unset (pod CVMs) or null keeps
# the checks above, applied only when PCI shows vendor 0x10de, so a GPU-less
# boot is a clean no-op. [] refuses any NVIDIA PCI function. A non-empty list
# also requires every PCI GPU to be attested, each under a listed model.
#
# Runs once per boot. That is enough only because the guest kernel has PCI
# hotplug compiled out, so the host cannot add a GPU later; kernel/c8s.config
# pins it and images/node-guest/tests/worker-invariants.sh enforces it. A
# /sys/bus/pci/rescan by guest root or any privileged platform pod is not
# covered (#669).
set -eu

API=${GPU_CC_API:-http://127.0.0.1:8400}
DRIVER_TIMEOUT=${GPU_CC_DRIVER_TIMEOUT:-180}
API_TIMEOUT=${GPU_CC_API_TIMEOUT:-60}

fail() {
    echo "gpu-cc-enforce: $1 — refusing to start the node (GPU memory would be unprotected)." >&2
    exit 1
}

PCI_DEVICES=/sys/bus/pci/devices

# policy_mode FILE — print omitted, cpu-only or models, or fail unless FILE
# holds exactly one null or array of distinct non-empty strings.
policy_mode() {
    jq -rs '
        if length == 1 and (.[0] | type == "null" or (type == "array"
            and all(.[]; type == "string" and . != "")
            and length == (unique | length)))
        then .[0] | if . == null then "omitted" elif . == [] then "cpu-only" else "models" end
        else error("not null or a list of distinct non-empty strings") end' "$1"
}

nvidia_present() {
    for vendor in "$PCI_DEVICES"/*/vendor; do
        [ -e "$vendor" ] || continue
        if [ "$(cat "$vendor")" = "0x10de" ]; then
            return 0
        fi
    done
    return 1
}

# pci_devices — print the PCI device directories, one per line; fail unless
# the inventory is readable. A readable empty inventory prints nothing.
pci_devices() {
    entries=$(ls -A "$PCI_DEVICES") || fail "cannot read the PCI inventory at $PCI_DEVICES"
    [ -n "$entries" ] || return 0
    for device in "$PCI_DEVICES"/*; do
        printf '%s\n' "$device"
    done
}

# pci_vendor DEVICE, pci_class DEVICE — print the id, failing unless it is
# readable and well formed.
pci_vendor() {
    vendor=$(cat "$1/vendor") || fail "cannot read PCI vendor of ${1##*/}"
    case "$vendor" in
    0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f]) printf '%s\n' "$vendor" ;;
    *) fail "malformed PCI vendor of ${1##*/}" ;;
    esac
}
pci_class() {
    class=$(cat "$1/class") || fail "cannot read PCI class of ${1##*/}"
    case "$class" in
    0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) printf '%s\n' "$class" ;;
    *) fail "malformed PCI class of ${1##*/}" ;;
    esac
}

require_no_nvidia_function() {
    devices=$(pci_devices)
    for device in $devices; do
        vendor=$(pci_vendor "$device")
        [ "$vendor" != 0x10de ] \
            || fail "NVIDIA PCI function ${device##*/} present, but this worker's nvidiaGPUModels is [] (CPU-only)"
    done
    echo "gpu-cc-enforce: no NVIDIA PCI function present, as this worker's CPU-only policy requires"
}

is_nvidia_gpu() { # is_nvidia_gpu VENDOR CLASS — base class 0x03 is a display controller.
    [ "$1" = 0x10de ] && case "$2" in 0x03*) true ;; *) false ;; esac
}

# bus_address IDS — one per line, each as lowercase domain:bus:device.function
# with the domain's leading zeros stripped, so sysfs (0000:0b:00.0) and
# nvidia-smi (00000000:0B:00.0) spellings compare equal.
bus_address() {
    printf '%s\n' "$1" | tr 'A-F' 'a-f' | sed 's/^0*\([0-9a-f]\)/\1/'
}

pci_gpu_addresses() {
    devices=$(pci_devices)
    for device in $devices; do
        vendor=$(pci_vendor "$device")
        class=$(pci_class "$device")
        if is_nvidia_gpu "$vendor" "$class"; then
            bus_address "${device##*/}"
        fi
    done
}

sorted() { printf '%s\n' "$1" | sort; }
one_line() { printf '%s' "$1" | tr '\n' ' '; }
count_lines() { printf '%s\n' "$1" | grep -c . || true; }

# Deadlines are checked before sleeping, so a zero timeout means one attempt.
deadline() { echo $(( $(date +%s) + $1 )); }
expired() { [ "$(date +%s)" -ge "$1" ]; }

# The out-of-tree module load and the GPU function-level reset can still be
# settling when persistenced reports started; nvidia-cc-ready used to absorb
# that wait, but this unit now runs before it. A driver that never comes up
# cannot vouch for anything, so that is fatal too.
wait_for_driver() {
    driver_deadline=$(deadline "$DRIVER_TIMEOUT")
    until status=$(nvidia-smi conf-compute -f 2>&1); do
        expired "$driver_deadline" && fail "nvidia-smi conf-compute -f failed: $status"
        sleep 2
    done
}

# Driver 595 prints "CC status: ON"; older drivers "CC feature: ON". One line
# per GPU with -i, one aggregate line without, so an aggregate check can miss
# a single CC-off GPU among several. Query each GPU instead, and name the
# offending one on failure. ROWS holds one "ID, UUID" line per GPU, where ID
# is an index or PCI bus id as `nvidia-smi -i` accepts.
#
# CC on is not enough: devtools mode relaxes CC protections for debugging and
# profiling, and GPUs that share NVLink protect that traffic only in the NVLE
# multi-GPU mode. Each GPU must report devtools off, and with more than one
# GPU, NVLE (the same rules as confos's general-purpose-gpu-check).
require_cc_on_gpus() { # require_cc_on_gpus ROWS
    [ -n "$1" ] || fail "nvidia-smi enumerates no GPU despite CC mode on"
    cc_gpus=$(count_lines "$1")
    while read -r cc_gpu_line; do
        cc_gpu_id=${cc_gpu_line%%,*}
        cc_gpu_uuid=${cc_gpu_line#*, }
        cc_status=$(nvidia-smi conf-compute -f -i "$cc_gpu_id" 2>&1) \
            || fail "nvidia-smi conf-compute -f -i $cc_gpu_id failed: $cc_status"
        cc_line=$(printf '%s\n' "$cc_status" | grep -iE 'cc (feature|status)[[:space:]]*:' || true)
        [ -n "$cc_line" ] || fail "cannot parse CC status for GPU $cc_gpu_id ($cc_gpu_uuid): $cc_status"
        if printf '%s\n' "$cc_line" | grep -qviE ':[[:space:]]*(on|enabled)[[:space:]]*$'; then
            fail "GPU $cc_gpu_id ($cc_gpu_uuid) not in CC mode ($cc_line). Enable GPU CC mode on the host (nvidia_gpu_tools.py --set-cc-mode=on)"
        fi
        require_cc_setting "$cc_gpu_id" "$cc_gpu_uuid" -d 'devtools mode' off
        if [ "$cc_gpus" -gt 1 ]; then
            require_cc_setting "$cc_gpu_id" "$cc_gpu_uuid" -mgm 'multi-gpu mode' nvle
        fi
    done <<EOF
$1
EOF
    echo "gpu-cc-enforce: all $cc_gpus NVIDIA GPU(s) in CC mode with devtools off (NVLE if more than one)"
}

# require_cc_setting ID UUID FLAG NAME VALUE — `nvidia-smi conf-compute FLAG
# -i ID` must print exactly one "NAME: VALUE" line (case-insensitive).
require_cc_setting() {
    setting=$(nvidia-smi conf-compute "$3" -i "$1" 2>&1) \
        || fail "nvidia-smi conf-compute $3 -i $1 failed: $setting"
    setting_line=$(printf '%s\n' "$setting" | grep -iE "^[[:space:]]*$4[[:space:]]*:" || true)
    [ "$(count_lines "$setting_line")" = 1 ] \
        || fail "cannot parse $4 for GPU $1 ($2): $setting"
    printf '%s\n' "$setting_line" | grep -qiE ":[[:space:]]*$5[[:space:]]*\$" \
        || fail "GPU $1 ($2) has $setting_line, need $5"
}

# post PATH JSON — POST to attestation-api; print the body on 200, else fail
# with the status and body.
post() {
    body=$(mktemp)
    # The request JSON must NOT travel in argv: an 8-GPU /verify bundle exceeds
    # ARG_MAX and curl dies with "Argument list too long", which fails the gate
    # and powers the node off. Measured on b200-dev-1: 1 GPU fits, 8 does not.
    # Feed it on stdin instead, which has no size limit.
    req=$(mktemp)
    printf '%s' "$2" > "$req"
    code=$(curl -sS -o "$body" -w '%{http_code}' -X POST \
        -H 'content-type: application/json' --data-binary @"$req" "$API$1" 2>&1) \
        || { rm -f "$body" "$req"; fail "POST $1: $code"; }
    rm -f "$req"
    if [ "$code" != 200 ]; then
        resp=$(cat "$body"); rm -f "$body"
        fail "POST $1 returned $code: $resp"
    fi
    cat "$body"; rm -f "$body"
}

# attest_and_verify — set $platform, $attest and $verdict from one
# /attest + /verify round trip under a fresh nonce.
attest_and_verify() {
    api_deadline=$(deadline "$API_TIMEOUT")
    until curl -sf "$API/health" >/dev/null 2>&1; do
        expired "$api_deadline" && fail "attestation-api not up at $API within ${API_TIMEOUT}s"
        sleep 2
    done

    platform_json=$(curl -sf "$API/platform") || fail "GET /platform failed"
    platform=$(printf '%s' "$platform_json" | jq -r '.platform // empty')
    [ -n "$platform" ] || fail "attestation-api detected no TEE platform"

    nonce=$(head -c 32 /dev/urandom | base64 -w0)
    attest=$(post /attest "$(jq -cn --arg p "$platform" --arg n "$nonce" \
        '{platform: $p, report_data: $n, nvidia_gpu: true}')")
    printf '%s' "$attest" | jq -e '.nvidia_gpu != null' >/dev/null \
        || fail "/attest returned no GPU evidence"

    verify_req=$(printf '%s' "$attest" | jq -c --arg n "$nonce" \
        '{platform, evidence, nvidia_gpu, params: {expected_report_data: $n, nvidia_gpu_user_nonce: $n, nvidia_gpu_required: true}}')
    verdict=$(post /verify "$verify_req")
}

# require_attested_gpus COUNT — attestation-api already errors (non-200) on a
# failed NRAS check or device policy; the field checks guard against a
# verdict that merely omits the GPU section, and the count against a
# partially collected bundle.
require_attested_gpus() {
    verified=$(printf '%s' "$verdict" | jq -r --argjson want "$1" '
        .result as $r
        | ($r.claims.nvidia_gpu // {}) as $g
        | [$g.devices[]? | select(.arch != "LS10")] | length as $gpus
        | if $r.signature_valid == true
            and $r.report_data_match == true
            and $g.overall_ok == true
            and $g.nonce_binding_ok == true
            and $gpus >= $want
          then "ok \($gpus)"
          else "bad signature_valid=\($r.signature_valid) report_data_match=\($r.report_data_match) overall_ok=\($g.overall_ok) nonce_binding_ok=\($g.nonce_binding_ok) gpus=\($gpus) want=\($want)"
          end') || fail "cannot parse /verify response: $verdict"
    case "$verified" in
    ok\ *) echo "gpu-cc-enforce: ${verified#ok } NVIDIA GPU(s) attested (platform $platform)" ;;
    *) fail "GPU attestation rejected: ${verified#bad }" ;;
    esac
}

# require_evidence_per_gpu COUNT — the collector tolerates a failed GPU
# collection when another device succeeds, so require one local GPU record
# per GPU and no record of an unknown architecture.
require_evidence_per_gpu() {
    outcome=$(printf '%s' "$attest" | jq -rs --argjson want "$1" '
        if length != 1 or (.[0].nvidia_gpu.devices | type) != "array"
        then "not exactly one /attest response with a list of device evidence"
        else
            [.[0].nvidia_gpu.devices[].arch] as $arch
            | [$arch[] | select(. == "HOPPER" or . == "BLACKWELL")] as $gpus
            | [$arch[] | select(. != "HOPPER" and . != "BLACKWELL" and . != "LS10")] as $unknown
            | [ (if ($gpus | length) != $want
                 then "\($gpus | length) GPU evidence records for \($want) GPUs" else empty end),
                (if ($unknown | length) > 0
                 then "evidence of unknown architecture \($unknown | tojson)" else empty end)
              ]
            | if length == 0 then "ok" else join("; ") end
        end') || fail "cannot parse /attest response"
    [ "$outcome" = ok ] || fail "incomplete GPU evidence: $outcome"
}

evidence_record_count() { printf '%s' "$attest" | jq '[.nvidia_gpu.devices[]?] | length'; }

# require_permitted_gpus POLICY COUNT RECORDS — every verdict check is true;
# its devices match the RECORDS local evidence records one for one, each of
# verified kind gpu or switch; exactly COUNT are GPUs, each with its own UEID
# and a raw hwmodel listed in the POLICY file.
require_permitted_gpus() {
    outcome=$(printf '%s' "$verdict" | jq -rs --slurpfile policy "$1" --argjson want "$2" --argjson records "$3" '
        if length != 1 or (.[0].result.claims.nvidia_gpu.devices | type) != "array"
        then "not exactly one /verify verdict with a list of verified devices"
        else
            $policy[0] as $models
            | .[0].result as $r
            | $r.claims.nvidia_gpu as $g
            | $g.devices as $devices
            | [$devices[] | select(.kind == "gpu")] as $gpus
            | [ ($r.signature_valid, $r.report_data_match, $g.overall_ok, $g.nonce_binding_ok
                  | select(. != true) | "a verification check is \(tojson)"),
                ($devices[] | select(.kind != "gpu" and .kind != "switch")
                  | "a verified device of unknown kind \(.kind | tojson)"),
                (if ($devices | length) != $records
                 then "\($devices | length) verified devices for \($records) evidence records" else empty end),
                (if ($gpus | length) != $want
                 then "\($gpus | length) verified GPUs for \($want) GPUs" else empty end),
                ($gpus[] | select(.ueid | type != "string" or . == "")
                  | "a verified GPU without a UEID"),
                (if ([$gpus[].ueid] | unique | length) != ($gpus | length)
                 then "a repeated GPU UEID" else empty end),
                ($gpus[] | select(.hwmodel as $m | any($models[]; . == $m) | not)
                  | "GPU model \(.hwmodel | tojson) is not permitted")
              ]
            | if length == 0 then "ok" else join("; ") end
        end') || fail "cannot parse /verify response"
    [ "$outcome" = ok ] || fail "GPU attestation rejected under this worker's nvidiaGPUModels: $outcome"
    echo "gpu-cc-enforce: $2 NVIDIA GPU(s) attested with permitted models (platform $platform)"
}

require_cc_gpus() {
    if ! nvidia_present; then
        echo "gpu-cc-enforce: no NVIDIA GPU present; nothing to enforce"
        return
    fi
    wait_for_driver
    cc_gpu_list=$(nvidia-smi --query-gpu=index,uuid --format=csv,noheader 2>&1) \
        || fail "nvidia-smi --query-gpu failed: $cc_gpu_list"
    require_cc_on_gpus "$cc_gpu_list"
    # Every GPU the driver enumerates must appear in the verified claims:
    # attestation-api tolerates a per-device collection failure (it only rejects
    # an empty bundle), so a count mismatch means a GPU slipped past NRAS.
    gpu_uuids=$(nvidia-smi --query-gpu=uuid --format=csv,noheader 2>&1) \
        || fail "nvidia-smi --query-gpu failed: $gpu_uuids"
    gpu_count=$(count_lines "$gpu_uuids")
    [ "$gpu_count" -gt 0 ] || fail "nvidia-smi enumerates no GPU despite CC mode on"
    attest_and_verify
    require_attested_gpus "$gpu_count"
}

# require_cc_gpus_of_models POLICY — one driver inventory, keyed by PCI bus id,
# must equal the PCI GPUs and drives the CC checks and the expected count.
require_cc_gpus_of_models() {
    pci_gpus=$(pci_gpu_addresses)
    [ -n "$pci_gpus" ] || fail "no NVIDIA GPU on PCI, but this worker's nvidiaGPUModels requires one"
    wait_for_driver
    driver_gpus=$(nvidia-smi --query-gpu=pci.bus_id,uuid --format=csv,noheader 2>&1) \
        || fail "nvidia-smi --query-gpu failed: $driver_gpus"
    driver_addresses=$(bus_address "$(printf '%s\n' "$driver_gpus" | cut -d, -f1)")
    [ "$(sorted "$driver_addresses")" = "$(sorted "$pci_gpus")" ] \
        || fail "the NVIDIA driver enumerates GPUs at [$(one_line "$driver_addresses")] but PCI has [$(one_line "$pci_gpus")]"
    require_cc_on_gpus "$driver_gpus"
    gpu_count=$(count_lines "$driver_gpus")
    attest_and_verify
    require_evidence_per_gpu "$gpu_count"
    require_permitted_gpus "$1" "$gpu_count" "$(evidence_record_count)"
}

mode=omitted
if [ "${GPU_CC_POLICY_FILE+set}" = set ]; then
    # One read of the staged file: every later check uses this copy.
    policy=$(mktemp)
    trap 'rm -f "$policy"' EXIT
    cp "$GPU_CC_POLICY_FILE" "$policy" \
        || fail "cannot read this worker's nvidiaGPUModels from '$GPU_CC_POLICY_FILE'"
    mode=$(policy_mode "$policy") \
        || fail "this worker's staged nvidiaGPUModels in '$GPU_CC_POLICY_FILE' is malformed"
fi
case "$mode" in
omitted) require_cc_gpus ;;
cpu-only) require_no_nvidia_function ;;
models) require_cc_gpus_of_models "$policy" ;;
esac
