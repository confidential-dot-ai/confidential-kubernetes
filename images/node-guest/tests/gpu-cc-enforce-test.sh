#!/bin/bash
# Unit test for gpu-cc-enforce.sh: a GPU-less boot is a no-op, every CC-on
# wording passes, and any GPU with CC off (checked per device, so one CC-off
# GPU among several still fails the gate), devtools mode, a multi-GPU guest
# outside NVLE, an unparseable status, a dead
# driver, or a failed/partial attestation fails the gate. A staged
# nvidiaGPUModels list of [] refuses any NVIDIA PCI function; a non-empty one
# also requires every PCI GPU to attest under a listed raw model. Root-free:
# fakes the PCI sysfs tree under a temp root and shadows nvidia-smi and curl
# with stubs on PATH (jq is the real one).
set -u
unset GPU_CC_POLICY_FILE

TESTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$TESTS_DIR/lib.sh"
SCRIPT=${GPU_CC_SCRIPT:-"$TESTS_DIR/../worker/mkosi.extra/usr/local/bin/gpu-cc-enforce.sh"}
[[ -x "$SCRIPT" ]] || { echo "script not found: $SCRIPT"; exit 2; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/api"

# Run the production script verbatim with the sysfs root rebased into $WORK,
# the stubs first on PATH, and zero wait budgets so a failing dependency
# fails on its first probe.
run_enforce() {
    sed -e "s|/sys/bus/pci/devices|$WORK/sys/bus/pci/devices|g" "$SCRIPT" \
        | PATH="$WORK/bin:$PATH" GPU_CC_DRIVER_TIMEOUT=0 GPU_CC_API_TIMEOUT=0 sh 2>"$WORK/stderr"
}
set_vendor() { # set_vendor HEXID
    rm -rf "$WORK/sys/bus/pci/devices"
    mkdir -p "$WORK/sys/bus/pci/devices/0000:0b:00.0"
    printf '%s' "$1" > "$WORK/sys/bus/pci/devices/0000:0b:00.0/vendor"
}
# stub_smi RC OUTPUT... — `nvidia-smi conf-compute -f` (no -i, the driver-
# ready probe) prints every OUTPUT line and exits RC; `conf-compute -f -i N`
# prints OUTPUT[N] (or OUTPUT[0] if N has no OUTPUT of its own, so a
# SMI_GPUS override beyond the given OUTPUTs still reports CC on); both
# `--query-gpu=index,uuid` and `--query-gpu=uuid` list $SMI_GPUS (default:
# number of OUTPUTs) GPUs; `--query-gpu=pci.bus_id,uuid` lists the bus ids in
# $WORK/smi-bus-ids, and `-i BUS_ID` selects the OUTPUT of that line's index.
# `conf-compute -d -i N` and `-mgm -i N` print devtools off and NVLE unless
# smi_setting overrides them.
stub_smi() {
    local rc=$1; shift
    local n=$#
    rm -f "$WORK/smi-d" "$WORK/smi-mgm"
    {
        echo '#!/bin/sh'
        echo 'echo "$*" >> "'"$WORK/smi-calls"'"'
        echo 'case "$1" in'
        echo '--query-gpu=index,uuid) i=0; while [ $i -lt '"${SMI_GPUS:-$n}"' ]; do echo "$i, GPU-$i"; i=$((i+1)); done; exit 0 ;;'
        echo '--query-gpu=uuid) i=0; while [ $i -lt '"${SMI_GPUS:-$n}"' ]; do echo "GPU-$i"; i=$((i+1)); done; exit 0 ;;'
        echo '--query-gpu=pci.bus_id,uuid) i=0; while read -r b; do echo "$b, GPU-$i"; i=$((i+1)); done < "'"$WORK/smi-bus-ids"'"; exit 0 ;;'
        echo 'esac'
        echo 'if [ "$1" = conf-compute ] && [ "$3" = -i ] && { [ "$2" = -d ] || [ "$2" = -mgm ]; }; then'
        echo '  id=$4'
        echo '  case "$id" in *:*) id=$(grep -nxF "$id" "'"$WORK/smi-bus-ids"'" | cut -d: -f1); id=$((id-1)) ;; esac'
        echo '  f="'"$WORK/smi"'$2"'
        echo '  if [ -e "$f" ]; then line=$(sed -n "$((id+1))p" "$f"); [ -n "$line" ] || line=$(sed -n 1p "$f"); echo "$line"; exit 0; fi'
        echo '  case "$2" in -d) echo "DevTools Mode: OFF" ;; -mgm) echo "Multi-GPU Mode: NVLE" ;; esac; exit 0'
        echo 'fi'
        echo 'if [ "$1 $2" = "conf-compute -f" ] && [ "$3" = "-i" ]; then'
        echo '  id=$4'
        echo '  case "$id" in *:*) id=$(grep -nxF "$id" "'"$WORK/smi-bus-ids"'" | cut -d: -f1); [ -n "$id" ] || { echo "No devices were found"; exit 6; }; id=$((id-1)) ;; esac'
        echo '  case "$id" in'
        local i=0 out
        for out in "$@"; do
            printf '  %s) echo "%s" ;;\n' "$i" "$out"
            i=$((i+1))
        done
        printf '  *) echo "%s" ;;\n' "$1"
        echo '  esac'
        echo "  exit $rc"
        echo 'fi'
        printf 'echo "%s"\n' "$@"
        echo "exit $rc"
    } > "$WORK/bin/nvidia-smi"
    chmod +x "$WORK/bin/nvidia-smi"
}

# smi_setting FLAG LINE... — `conf-compute FLAG -i N` prints LINE[N] (or
# LINE[0] if N has no LINE of its own).
smi_setting() {
    local flag=$1; shift
    printf '%s\n' "$@" > "$WORK/smi$flag"
}

# The curl stub serves $WORK/api/<endpoint>.{code,body}; a missing file is a
# connection failure. POST bodies are recorded in $WORK/api/<endpoint>.req.
cat > "$WORK/bin/curl" <<'EOF'
#!/bin/sh
out=""; url=""; data=""
while [ $# -gt 0 ]; do
    case "$1" in
    -o) out=$2; shift ;;
    --data-binary) data=$2; shift ;;
    http*) url=$1 ;;
    esac
    shift
done
ep=${url##*/}
# Real curl reads the body from a file when the argument starts with @
# (gpu-cc-enforce does this so an 8-GPU /verify bundle cannot exceed
# ARG_MAX). Resolve it here, or the recorded request would be the
# filename instead of the body and every request assertion would pass
# vacuously.
case "$data" in
    @?*) data=$(cat "${data#@}") ;;
esac
[ -n "$data" ] && printf '%s' "$data" > "$API_DIR/$ep.req"
[ -e "$API_DIR/$ep.code" ] || { echo "curl: (7) Failed to connect" >&2; exit 7; }
code=$(cat "$API_DIR/$ep.code")
if [ -n "$out" ]; then
    cp "$API_DIR/$ep.body" "$out"; printf '%s' "$code"; exit 0
fi
[ "$code" = 200 ] || exit 22   # -f
cat "$API_DIR/$ep.body"
EOF
chmod +x "$WORK/bin/curl"
export API_DIR=$WORK/api
api() { # api ENDPOINT CODE BODY
    printf '%s' "$2" > "$WORK/api/$1.code"
    printf '%s' "$3" > "$WORK/api/$1.body"
}
api_down() { rm -f "$WORK/api/$1".*; }

# verdict GPUS [OVERRIDE_JQ] — a passing /verify body for GPUS Hopper
# devices plus one NVSwitch, optionally mutated by a jq expression.
verdict() {
    jq -cn --argjson n "$1" '{result: {
        signature_valid: true, platform: "tdx", report_data_match: true,
        claims: {nvidia_gpu: {overall_ok: true, nonce_binding_ok: true,
            devices: ([range($n) | {arch: "HOPPER", secboot: true}] + [{arch: "LS10"}])}}}}' \
        | jq -c "${2:-.}"
}
attest_body='{"platform":"tdx","evidence":{"quote":"AAAA"},"nvidia_gpu":{"devices":[{"arch":"HOPPER"}]}}'
all_up() {
    rm -f "$WORK/api"/*
    api health 200 ok
    api platform 200 '{"platform":"tdx"}'
    api attest 200 "$attest_body"
    api verify 200 "$(verdict "${SMI_GPUS:-1}")"
}

CASE="no nvidia device"
set_vendor 0x8086
stub_smi 1 "No devices were found"
api_down health
ok "no-op without a GPU even when nvidia-smi fails" run_enforce

CASE="cc on (driver 595 wording)"
set_vendor 0x10de
stub_smi 0 "CC status: ON"
all_up
ok "passes" run_enforce
ok "attest request binds a nonce and asks for GPU evidence" \
    jq -e '.nvidia_gpu == true and .platform == "tdx" and (.report_data | length) >= 40' "$WORK/api/attest.req" >/dev/null
ok "verify request forwards the same nonce and requires the GPU bundle" \
    bash -c 'n=$(jq -r .report_data "$1/attest.req"); jq -e --arg n "$n" ".params.expected_report_data == \$n and .params.nvidia_gpu_user_nonce == \$n and .params.nvidia_gpu_required == true and .nvidia_gpu != null" "$1/verify.req" >/dev/null' _ "$WORK/api"

CASE="cc on (older 'CC feature' wording)"
stub_smi 0 "CC feature: ON"
ok "passes" run_enforce

CASE="cc off"
stub_smi 0 "CC status: OFF"
ok "fails" not run_enforce
ok "names the cause" stderr_has "not in CC mode"

CASE="one of two gpus off"
stub_smi 0 "CC status: ON" "CC status: OFF"
ok "fails when any GPU is off" not run_enforce
ok "names the offending GPU's index and uuid" stderr_has "GPU 1 (GPU-1)"

CASE="unparseable status"
stub_smi 0 "Confidential Compute is not supported on this device"
ok "fails when no CC status line is printed" not run_enforce
ok "names the cause" stderr_has "cannot parse"

CASE="driver not up"
stub_smi 9 "NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver"
ok "fails when nvidia-smi errors" not run_enforce
ok "names the cause" stderr_has "conf-compute -f failed"

CASE="gpu query fails after cc check"
stub_smi 0 "CC status: ON"
all_up
sed -i 's|^--query-gpu=uuid) .*|--query-gpu=uuid) echo "Unable to determine the device handle"; exit 15 ;;|' "$WORK/bin/nvidia-smi"
ok "fails when nvidia-smi cannot enumerate" not run_enforce
ok "names the cause" stderr_has "query-gpu failed"

CASE="platform endpoint down"
stub_smi 0 "CC status: ON"
all_up; api_down platform
ok "fails when GET /platform errors" not run_enforce
ok "names the cause" stderr_has "GET /platform failed"

CASE="attestation-api down"
all_up; api_down health
ok "fails when attestation-api never answers" not run_enforce
ok "names the cause" stderr_has "attestation-api not up"

CASE="attest fails"
all_up; api attest 500 '{"error":"NVAT SDK init failed"}'
ok "fails when /attest errors" not run_enforce
ok "names the cause" stderr_has "POST /attest returned 500"

CASE="attest without gpu evidence"
all_up; api attest 200 '{"platform":"tdx","evidence":{"quote":"AAAA"}}'
ok "fails when the bundle is missing" not run_enforce
ok "names the cause" stderr_has "no GPU evidence"

CASE="verify rejects"
all_up; api verify 400 '{"error":"NVIDIA GPU attestation: NRAS overall result is false"}'
ok "fails when /verify errors" not run_enforce
ok "names the cause" stderr_has "NRAS overall result is false"

CASE="verify passes but omits the gpu section"
all_up; api verify 200 "$(verdict 1 'del(.result.claims.nvidia_gpu)')"
ok "fails" not run_enforce
ok "names the cause" stderr_has "overall_ok=null"

CASE="verify passes but report_data differs"
all_up; api verify 200 "$(verdict 1 '.result.report_data_match = false')"
ok "fails" not run_enforce
ok "names the cause" stderr_has "report_data_match=false"

CASE="one of two gpus missing from the verified bundle"
SMI_GPUS=2 stub_smi 0 "CC status: ON"
api verify 200 "$(verdict 1)"
ok "fails when fewer GPUs attested than enumerated" not run_enforce
ok "names the cause" stderr_has "gpus=1 want=2"
api verify 200 "$(verdict 2)"
ok "passes once both attest (the NVSwitch does not count)" run_enforce

CASE="devtools mode"
SMI_GPUS=1 stub_smi 0 "CC status: ON"
all_up
smi_setting -d "DevTools Mode: ON"
ok "fails" not run_enforce
ok "names the cause" stderr_has "GPU 0 (GPU-0) has DevTools Mode: ON, need off"

CASE="one of two gpus in devtools mode"
SMI_GPUS=2 stub_smi 0 "CC status: ON"
SMI_GPUS=2 all_up
smi_setting -d "DevTools Mode: OFF" "DevTools Mode: ON"
ok "fails when any GPU is in devtools mode" not run_enforce
ok "names the offending GPU" stderr_has "GPU 1 (GPU-1) has DevTools Mode: ON"

CASE="unparseable devtools mode"
SMI_GPUS=1 stub_smi 0 "CC status: ON"
all_up
smi_setting -d "Not Supported"
ok "fails" not run_enforce
ok "names the cause" stderr_has "cannot parse devtools mode"

CASE="multi-gpu mode"
SMI_GPUS=2 stub_smi 0 "CC status: ON"
SMI_GPUS=2 all_up
ok "two GPUs in NVLE pass" run_enforce
ok "asks each GPU for its multi-GPU mode" grep -qx "conf-compute -mgm -i 1" "$WORK/smi-calls"
for mode in "Protected PCIe" "None"; do
    smi_setting -mgm "Multi-GPU Mode: NVLE" "Multi-GPU Mode: $mode"
    ok "fails when one GPU is in $mode" not run_enforce
    ok "names the offending GPU ($mode)" stderr_has "GPU 1 (GPU-1) has Multi-GPU Mode: $mode, need nvle"
done
SMI_GPUS=1 stub_smi 0 "CC status: ON"
all_up
smi_setting -mgm "Multi-GPU Mode: None"
ok "a single GPU needs no NVLE" run_enforce

# ---- nvidiaGPUModels staged by the worker document ----

A="GH100 A01 GSP BROM"
B="GB100 A01 GSP BROM"
C="GH100 A02 GSP BROM"

# run_policy JSON — run the gate with JSON staged as this worker's nvidiaGPUModels.
run_policy() {
    printf '%s' "$1" > "$WORK/policy.json"
    (export GPU_CC_POLICY_FILE="$WORK/policy.json"; run_enforce)
}
policy_of() { jq -cn '$ARGS.positional' --args "$@"; }

pci_reset() {
    rm -rf "$WORK/sys/bus/pci/devices"
    mkdir -p "$WORK/sys/bus/pci/devices"
    : > "$WORK/smi-bus-ids"
}
pci_add() { # pci_add ADDRESS VENDOR CLASS
    mkdir -p "$WORK/sys/bus/pci/devices/$1"
    printf '%s\n' "$2" > "$WORK/sys/bus/pci/devices/$1/vendor"
    printf '%s\n' "$3" > "$WORK/sys/bus/pci/devices/$1/class"
}
cpu_only_boot() {
    pci_reset
    pci_add 0000:00:02.0 0x1af4 0x020000
    stub_smi 9 "NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver"
    rm -f "$WORK/api"/*
}
# model_verdict MODEL... — a passing /verify body: one verified GPU per raw
# MODEL, each with its own UEID, plus one verified NVSwitch.
model_verdict() {
    jq -cn '{result: {signature_valid: true, platform: "tdx", report_data_match: true,
        claims: {nvidia_gpu: {overall_ok: true, nonce_binding_ok: true,
            devices: ([$ARGS.positional | to_entries[]
                | {arch: "HOPPER", kind: "gpu", ueid: "ueid-\(.key)", hwmodel: .value, secboot: true}]
                + [{arch: "LS10", kind: "switch", ueid: "ueid-switch", hwmodel: "LS_10 A01 FSP BROM"}])}}}}' \
        --args "$@"
}
# gpu_boot MODEL... — a virtio NIC, an NVSwitch and one CC-on GPU per MODEL on
# PCI and in the driver; /attest collects each, /verify passes with each GPU
# verified under its raw MODEL.
gpu_boot() {
    pci_reset
    pci_add 0000:00:02.0 0x1af4 0x020000
    pci_add 0000:20:00.0 0x10de 0x068000
    local i=0 _
    for _ in "$@"; do
        pci_add "0000:1$i:00.0" 0x10de 0x030200
        printf '00000000:1%s:00.0\n' "$i" >> "$WORK/smi-bus-ids"
        i=$((i+1))
    done
    SMI_GPUS=$# stub_smi 0 "CC status: ON"
    rm -f "$WORK/api"/*
    api health 200 ok
    api platform 200 '{"platform":"tdx"}'
    api attest 200 "$(jq -cn --argjson n $# '{platform: "tdx", evidence: {quote: "AAAA"},
        nvidia_gpu: {binding: "sha256", devices: ([range($n) | {arch: "HOPPER"}] + [{arch: "LS10"}])}}')"
    api verify 200 "$(model_verdict "$@")"
}
edit_api() { # edit_api ENDPOINT JQ — rewrite the served body with JQ.
    jq -c "$2" "$WORK/api/$1.body" > "$WORK/api/$1.edit"
    mv "$WORK/api/$1.edit" "$WORK/api/$1.body"
}

CASE="policy handoff"
cpu_only_boot
(export GPU_CC_POLICY_FILE="$WORK/absent"; run_enforce)
ok "fails when the staged file is missing, even CPU-only" test $? -ne 0
ok "names the cause" stderr_has "cannot read this worker's nvidiaGPUModels"
for bad in '' '["A"' 'null null' '[] []' '"A"' '{}' 'true' '[1]' '[""]' '[null]' '[["A"]]' '["A","A"]'; do
    ok "fails on staged value '$bad'" not run_policy "$bad"
done
ok "names the cause" stderr_has "staged nvidiaGPUModels in '$WORK/policy.json' is malformed"

CASE="policy file unset or empty path"
(export GPU_CC_POLICY_FILE=""; run_enforce)
ok "an empty GPU_CC_POLICY_FILE fails rather than acting omitted" test $? -ne 0

CASE="omitted (null)"
cpu_only_boot
ok "CPU-only boot passes without a driver or attestation" run_policy null
set_vendor 0x10de
stub_smi 0 "CC status: ON"
all_up
ok "a GPU passes on a verdict without kind or model, as before" run_policy null

CASE="cpu-only ([])"
cpu_only_boot
pci_add 0000:00:03.0 0x15b3 0x020000
ok "a virtio and a ConnectX NIC pass without a driver or attestation" run_policy '[]'
pci_add 0000:0b:00.0 0x10de 0x030200
ok "a GPU the driver does not report fails" not run_policy '[]'
ok "names the function" stderr_has "NVIDIA PCI function 0000:0b:00.0 present"
cpu_only_boot; pci_add 0000:0b:00.1 0x10de 0x040300
ok "a lone NVIDIA audio function fails" not run_policy '[]'
cpu_only_boot; pci_add 0000:20:00.0 0x10de 0x068000
ok "a lone NVSwitch fails" not run_policy '[]'
cpu_only_boot; mkdir -p "$WORK/sys/bus/pci/devices/0000:00:04.0"
ok "an unreadable vendor id fails" not run_policy '[]'
ok "names the cause" stderr_has "cannot read PCI vendor of 0000:00:04.0"
cpu_only_boot; printf 'garbage\n' > "$WORK/sys/bus/pci/devices/0000:00:02.0/vendor"
ok "a malformed vendor id fails" not run_policy '[]'
ok "names the cause" stderr_has "malformed PCI vendor of 0000:00:02.0"
: > "$WORK/sys/bus/pci/devices/0000:00:02.0/vendor"
ok "an empty vendor id fails" not run_policy '[]'
pci_reset
ok "a readable empty PCI inventory passes" run_policy '[]'
rm -rf "$WORK/sys/bus/pci/devices"
ok "a missing PCI inventory fails" not run_policy '[]'
ok "names the cause" stderr_has "cannot read the PCI inventory"
if (( EUID != 0 )); then
    pci_reset; pci_add 0000:00:02.0 0x1af4 0x020000
    chmod 000 "$WORK/sys/bus/pci/devices"
    ok "an inaccessible PCI inventory fails" not run_policy '[]'
    chmod 755 "$WORK/sys/bus/pci/devices"
fi

CASE="models: no GPU"
cpu_only_boot
ok "a CPU-only boot fails" not run_policy "$(policy_of "$A")"
ok "names the cause" stderr_has "no NVIDIA GPU on PCI"
pci_add 0000:20:00.0 0x10de 0x068000
ok "an NVSwitch alone fails" not run_policy "$(policy_of "$A")"

CASE="models: permitted"
gpu_boot "$A"
ok "one matching GPU passes" run_policy "$(policy_of "$A")"
ok "verify request still binds the attest nonce" \
    bash -c 'n=$(jq -r .report_data "$1/attest.req"); jq -e --arg n "$n" ".params.expected_report_data == \$n and .params.nvidia_gpu_user_nonce == \$n and .params.nvidia_gpu_required == true" "$1/verify.req" >/dev/null' _ "$WORK/api"
for gpus in "$A|$B" "$A|$A" "$B|$B" "$B|$A"; do
    IFS='|' read -r g1 g2 <<<"$gpus"
    gpu_boot "$g1" "$g2"
    ok "[A,B] permits $g1 + $g2" run_policy "$(policy_of "$A" "$B")"
done
gpu_boot "Z9 Future GSP BROM"
edit_api verify '.result.claims.nvidia_gpu.devices[0].arch = null'
ok "a GPU model c8s does not recognize passes when listed" run_policy "$(policy_of "Z9 Future GSP BROM")"
P1='say "hi"; $(false) * \'
P2=$'line\nbreak'
P3='GB100 Ä01 GSP BROM'
gpu_boot "$P1" "$P2" "$P3"
ok "punctuation, newline and non-ASCII models match byte for byte" run_policy "$(policy_of "$P1" "$P2" "$P3")"
gpu_boot $'GB100 A\xcc\x8801 GSP BROM'
ok "a canonically equivalent spelling does not match" not run_policy "$(policy_of "$P3")"
gpu_boot "$A"
ok "a policy beyond the argv size limit is read as data" \
    run_policy "$(jq -cn --arg a "$A" '[range(20000) | "padding model \(.)"] + [$a]')"

CASE="models: refused"
for gpus in "$A|$C" "$C|$A"; do
    IFS='|' read -r g1 g2 <<<"$gpus"
    gpu_boot "$g1" "$g2"
    ok "[A,B] refuses $g1 + $g2" not run_policy "$(policy_of "$A" "$B")"
done
ok "names the model" stderr_has "GPU model \"$C\" is not permitted"
gpu_boot "$A" "$B"
ok "[A] refuses A + B" not run_policy "$(policy_of "$A")"
for edit in 'del(.hwmodel)' '.hwmodel = null' '.hwmodel = ""' '.hwmodel = 1' '.hwmodel = [$a]' \
    '.hwmodel |= ascii_downcase' '.hwmodel += " "' '.hwmodel |= sub(" "; "  ")' \
    '.hwmodel = "GH100"' '.hwmodel = "H100"'; do
    gpu_boot "$A"
    edit_api verify ".result.claims.nvidia_gpu.devices[0] |= (\"$A\" as \$a | $edit)"
    ok "refuses a verified hwmodel after $edit" not run_policy "$(policy_of "$A")"
done
gpu_boot "$C"
edit_api attest ".nvidia_gpu.devices[0].hwmodel = \"$A\""
ok "a listed model in /attest does not override the verified one" not run_policy "$(policy_of "$A")"

CASE="models: inventory"
gpu_boot "$A" "$A"
printf 'x\n' > "$WORK/sys/bus/pci/devices/0000:10:00.0/class"
ok "a malformed PCI class fails" not run_policy "$(policy_of "$A")"
ok "names the cause" stderr_has "malformed PCI class of 0000:10:00.0"
gpu_boot "$A" "$A"
sed -i 's|^--query-gpu=index,uuid) .*|--query-gpu=index,uuid) exit 15 ;;|; s|^--query-gpu=uuid) .*|--query-gpu=uuid) exit 15 ;;|' "$WORK/bin/nvidia-smi"
ok "one bus-id inventory drives the CC checks and the count" run_policy "$(policy_of "$A")"
ok "CC is checked by bus id" grep -q "conf-compute -f -i 00000000:11:00.0" "$WORK/smi-calls"
gpu_boot "$A" "$A"
SMI_GPUS=2 stub_smi 0 "CC status: ON" "CC status: OFF"
ok "a CC-off GPU fails by its bus id" not run_policy "$(policy_of "$A")"
ok "names the GPU" stderr_has "GPU 00000000:11:00.0 (GPU-1) not in CC mode"

CASE="models: coverage"
gpu_boot "$A" "$A"
sed -i 1d "$WORK/smi-bus-ids"
ok "a PCI GPU the driver misses fails" not run_policy "$(policy_of "$A")"
ok "names the cause" stderr_has "the NVIDIA driver enumerates GPUs at"
gpu_boot "$A"
echo "00000000:30:00.0" >> "$WORK/smi-bus-ids"
ok "a driver GPU missing from PCI fails" not run_policy "$(policy_of "$A")"
gpu_boot "$A" "$A"
edit_api attest '.nvidia_gpu.devices |= .[1:]'
ok "one GPU evidence record short fails" not run_policy "$(policy_of "$A")"
ok "names the cause" stderr_has "1 GPU evidence records for 2 GPUs"
gpu_boot "$A"
edit_api attest '.nvidia_gpu.devices += [{arch: "RUBIN"}]'
edit_api verify '.result.claims.nvidia_gpu.devices += [{kind: "switch", ueid: "ueid-other"}]'
ok "an evidence record of unknown architecture fails" not run_policy "$(policy_of "$A")"
ok "names the cause" stderr_has 'evidence of unknown architecture \["RUBIN"\]'
gpu_boot "$A" "$A"
edit_api verify '.result.claims.nvidia_gpu.devices |= del(.[1])'
ok "a short verdict fails" not run_policy "$(policy_of "$A")"
gpu_boot "$A" "$A"
edit_api verify '.result.claims.nvidia_gpu.devices += [.result.claims.nvidia_gpu.devices[0] | .ueid = "ueid-extra"]'
ok "an extra verified GPU fails" not run_policy "$(policy_of "$A")"
gpu_boot "$A" "$A"
edit_api verify '.result.claims.nvidia_gpu.devices[1] = .result.claims.nvidia_gpu.devices[2]'
ok "a verified switch in place of a GPU fails" not run_policy "$(policy_of "$A")"
gpu_boot "$A" "$A"
edit_api verify '.result.claims.nvidia_gpu.devices[1].kind = "switch"'
ok "a GPU-architecture device verified as a switch does not count as a GPU" not run_policy "$(policy_of "$A")"
gpu_boot "$A"
edit_api verify '.result.claims.nvidia_gpu.devices |= map(.kind = "switch")'
ok "only switches fails" not run_policy "$(policy_of "$A")"
gpu_boot "$A"
edit_api verify '.result.claims.nvidia_gpu.devices |= del(.[-1])'
ok "a verdict dropping the switch fails" not run_policy "$(policy_of "$A")"
ok "names the cause" stderr_has "1 verified devices for 2 evidence records"
for edit in 'devices[0] |= del(.kind)' 'devices[0].kind = "nic"' 'devices[1] |= del(.kind)' 'devices[1].kind = null'; do
    gpu_boot "$A"
    edit_api verify ".result.claims.nvidia_gpu.$edit"
    ok "refuses after $edit" not run_policy "$(policy_of "$A")"
done
gpu_boot "$A" "$A"
edit_api verify '.result.claims.nvidia_gpu.devices[1].ueid = "ueid-0"'
ok "a repeated GPU UEID fails" not run_policy "$(policy_of "$A")"
ok "names the cause" stderr_has "a repeated GPU UEID"
for edit in 'del(.ueid)' '.ueid = ""' '.ueid = 7'; do
    gpu_boot "$A"
    edit_api verify ".result.claims.nvidia_gpu.devices[0] |= ($edit)"
    ok "refuses a GPU after $edit" not run_policy "$(policy_of "$A")"
done

CASE="models: earlier gates still refuse"
gpu_boot "$A" "$A"
stub_smi 0 "CC status: ON" "CC status: OFF"
ok "one GPU with CC off fails" not run_policy "$(policy_of "$A")"
for field in signature_valid report_data_match claims.nvidia_gpu.overall_ok claims.nvidia_gpu.nonce_binding_ok; do
    gpu_boot "$A"
    edit_api verify ".result.$field = false"
    ok "$field=false fails" not run_policy "$(policy_of "$A")"
done
gpu_boot "$A"
api verify 422 '{"error":"NVIDIA switch attestation: report nonce mismatch"}'
ok "a rejected verification (device policy, switch) fails" not run_policy "$(policy_of "$A")"

CASE="models: malformed responses"
for body in '' ' ' 'null' '[]' '{}' '{"result":{}}'; do
    gpu_boot "$A"
    api verify 200 "$body"
    ok "a 200 /verify body of '$body' fails" not run_policy "$(policy_of "$A")"
done
gpu_boot "$A"
api verify 200 "$(cat "$WORK/api/verify.body")$(cat "$WORK/api/verify.body")"
ok "two concatenated verdicts fail" not run_policy "$(policy_of "$A")"
ok "names the cause" stderr_has "not exactly one /verify verdict"
gpu_boot "$A"
edit_api verify '.result.claims.nvidia_gpu.devices |= (to_entries | map({key: (.key | tostring), value}) | from_entries)'
ok "verified devices as an object fail" not run_policy "$(policy_of "$A")"
gpu_boot "$A"
api attest 200 "$(cat "$WORK/api/attest.body")$(cat "$WORK/api/attest.body")"
ok "two concatenated /attest responses fail" not run_policy "$(policy_of "$A")"
gpu_boot "$A"
edit_api attest '.nvidia_gpu.devices |= (to_entries | map({key: (.key | tostring), value}) | from_entries)'
ok "device evidence as an object fails" not run_policy "$(policy_of "$A")"
gpu_boot "$A"
edit_api attest '.nvidia_gpu = {binding: "sha256"}'
ok "a GPU bundle without device evidence fails" not run_policy "$(policy_of "$A")"

summarize "gpu-cc-enforce"
