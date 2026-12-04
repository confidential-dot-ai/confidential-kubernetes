#!/bin/bash
# Run each image's production finalize hook against both attester
# configurations from the pinned confos tree. No image build or TEE is
# needed; GNU sed runs in Linux.
set -euo pipefail

TESTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [[ "${1:-}" != --inside ]]; then
    FINALIZE_SCRIPTS=(/taguest/ta/mkosi.finalize)
    for finalize in "$TESTS_DIR"/../*/mkosi.finalize; do
        FINALIZE_SCRIPTS+=("/ngi/${finalize#"$TESTS_DIR/../"}")
    done
    CONFOS_DIR=${CONFOS_DIR:-"$TESTS_DIR/../../../confos"}
    [[ -d "$CONFOS_DIR" ]] || { echo "CONFOS_DIR must name the pinned confos checkout" >&2; exit 2; }
    CONFOS_DIR=$(cd "$CONFOS_DIR" && pwd)
    for script in "${FINALIZE_SCRIPTS[@]}"; do
        docker run --rm --network=none \
            -v "$TESTS_DIR/..:/ngi:ro" \
            -v "$TESTS_DIR/../../ta-guest:/taguest:ro" \
            -v "$CONFOS_DIR:/confos:ro" \
            -e "FINALIZE_SCRIPT=$script" \
            debian:12 bash /ngi/tests/attester-finalize-test.sh --inside
    done
    exit 0
fi
[[ $(uname -s) == Linux ]] || { echo "--inside requires Linux" >&2; exit 2; }
. "$TESTS_DIR/lib.sh"
SCRIPT=${FINALIZE_SCRIPT:?FINALIZE_SCRIPT must name the finalize hook under test}
CONFOS_DIR=${CONFOS_DIR:-/confos}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export BUILDROOT=$WORK/root
mkdir -p "$BUILDROOT/etc/attestation-api"
CONFIG=$BUILDROOT/etc/attestation-api/config.toml

run_finalize() {
    RC=0
    bash "$SCRIPT" > "$WORK/stdout" 2> "$WORK/stderr" || RC=$?
}

for profile in attest attest-gpu; do
    CASE=$profile
    source_config=$CONFOS_DIR/mkosi/base/mkosi.profiles/$profile/mkosi.extra/etc/attestation-api/config.toml
    cp "$source_config" "$CONFIG"
    run_finalize
    ok "finalization succeeds" test "$RC" -eq 0
    ok "exactly one bind setting remains" test "$(grep -c '^bind = ' "$CONFIG")" -eq 1
    case "$SCRIPT" in
        */ta/mkosi.finalize)
            ok "bind is loopback only" grep -Fxq 'bind = "127.0.0.1:8400"' "$CONFIG"
            sed '/^bind = /d' "$CONFIG" > "$WORK/final-rest"
            ;;
        *)
            ok "bind is the node-local socket" grep -Fxq 'bind = "unix:///run/nri-image-policy/attestation-api.sock"' "$CONFIG"
            ok "socket is group-accessible" grep -Fxq 'socket_mode = "0660"' "$CONFIG"
            ok "socket group is the inventory group" grep -Fxq 'socket_group = 65532' "$CONFIG"
            ok "connections retain their limit" grep -Fxq 'max_connections = 256' "$CONFIG"
            ok "socket settings each appear once" test "$(grep -Ec '^(socket_mode|socket_group|max_connections) = ' "$CONFIG")" -eq 3
            sed '/^bind = /d; /^socket_mode = "0660"$/d; /^socket_group = 65532$/d; /^max_connections = 256$/d' "$CONFIG" > "$WORK/final-rest"
            ;;
    esac
    # The listener edit must preserve GPU quote and collateral-cache settings.
    sed '/^bind = /d' "$source_config" > "$WORK/source-rest"
    ok "all other configuration is preserved" cmp -s "$WORK/source-rest" "$WORK/final-rest"
done

source_config=$CONFOS_DIR/mkosi/base/mkosi.profiles/attest/mkosi.extra/etc/attestation-api/config.toml
for CASE in missing-bind changed-port already-loopback; do
    case "$CASE" in
        missing-bind) sed '/^bind = /d' "$source_config" > "$CONFIG" ;;
        changed-port) sed 's/0.0.0.0:8400/0.0.0.0:8401/' "$source_config" > "$CONFIG" ;;
        already-loopback) sed 's/0.0.0.0:8400/127.0.0.1:8400/' "$source_config" > "$CONFIG" ;;
    esac
    cp "$CONFIG" "$WORK/before"
    run_finalize
    ok "unexpected source configuration fails the build" test "$RC" -ne 0
    ok "rejected input is unchanged" cmp -s "$WORK/before" "$CONFIG"
done

if [[ "$SCRIPT" == */worker/mkosi.finalize ]]; then
    for setting in 'socket_mode = "0600"' 'socket_group = 1' 'max_connections = 128'; do
        CASE="existing $setting"
        sed "/^bind = /a $setting" "$source_config" > "$CONFIG"
        cp "$CONFIG" "$WORK/before"
        run_finalize
        ok "conflicting socket configuration fails the build" test "$RC" -ne 0
        ok "rejected input is unchanged" cmp -s "$WORK/before" "$CONFIG"
    done
fi

CASE=missing-config
rm "$CONFIG"
run_finalize
ok "missing source configuration fails the build" test "$RC" -ne 0
ok "missing source configuration is not synthesized" test ! -e "$CONFIG"

summarize "attester finalize ($SCRIPT)"
