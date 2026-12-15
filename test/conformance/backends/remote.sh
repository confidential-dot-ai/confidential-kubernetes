#!/usr/bin/env bash
# remote backend: a c8s cluster someone else booted and attested on a real
# TEE, reached as its operator and nothing more. No shell on a node or on the
# TA: what needs one (ctr, crictl, a restart) answers unsupported. Needs the
# c8s CLI on PATH, of the release the cluster runs. It reads what the e2e
# scripts read (test/e2e/lib.sh).
# Interface: common.sh.

: "${KUBECONFIG:?the operator kubeconfig of the cluster}"
: "${C8S_ALLOWLIST_URL:?the allowlist front door: the router, or the TA itself}"
: "${C8S_TA_URL:?the TA the launch of this cluster names}"
: "${C8S_OPERATOR_KEY:?the operator key of the launch}"
PLATFORM="${SUITE_PLATFORM:-remote}"
# Not the router's nginx digest: the served allowlist carries the router's
# pinned entry for that one, and lint refuses an any-argv entry beside it.
NGINX_IMAGE=nginxinc/nginx-unprivileged@sha256:56b8272e43a0525f67aed68d1e0794a712d10e3e45a563e118e9a77c817e6f86  # 1.30.5-alpine
# shellcheck source=common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
. "$C8S_ROOT/test/e2e/lib.sh"  # ta_measurement_args
ta_measurement_args

# Entries setup wrote, for teardown to delete: a list per TA, so a list left
# from another cluster is never deleted from this one.
written="${SUITE_RESULTS:-${TMPDIR:-/tmp}}/remote-backend-entries-$(printf %s "${C8S_TA_URL%/}" | cksum | cut -d' ' -f1)"

# The front door may be the TA itself, where no router answers at that address
# and the endpoint pin is the TA's own, not a node's.
front_door_is_ta() { [ "${C8S_ALLOWLIST_URL%/}" = "${C8S_TA_URL%/}" ]; }

# seconds <duration>: a Go duration of minutes and seconds, in seconds.
seconds() {
    [[ "$1" =~ ^(([0-9]+)m)?(([0-9]+)s)?$ ]] || { echo "backend: $1 is not minutes and seconds" >&2; return 1; }
    echo $((${BASH_REMATCH[2]:-0} * 60 + ${BASH_REMATCH[4]:-0}))
}

# shellcheck disable=SC2154  # measurement_args: set by ta_measurement_args above
# The router admits one write a second per client (curl_paced): a 429 is
# waited out. Input comes from a file, never stdin, so a retry can resend it.
# A replica set takes a write at the TA itself, under the TA's own pin.
al() {
    local err rc _
    local -a to=(--url "$C8S_ALLOWLIST_URL" "${measurement_args[@]}")
    if [ -n "${C8S_TA_PIN:-${C8S_MEASUREMENTS_CONFIG:-}}" ] && ta_replica_set; then
        to=(--url "$(ta_vm_url)" --image-policy-file "$(ta_pin)")
    fi
    err="$(mktemp)"
    for _ in $(seq 10); do
        c8s allowlist "$@" "${to[@]}" 2>"$err" && rc=0 || rc=$?
        if [ "$rc" -eq 0 ] || ! grep -q 'server returned 429' "$err"; then break; fi
        sleep 1
    done
    cat "$err" >&2
    rm -f "$err"
    return "$rc"
}

# A route write's base under the front door's pins: version first, so a write in between is a 412.
allowlist_base() {
    local version
    local -a to=(--url "$C8S_ALLOWLIST_URL" "${measurement_args[@]}")
    version="$(c8s allowlist list "${to[@]}" | awk 'NR == 1 {sub(/:$/, "", $2); print $2}')" || return
    [ -n "$version" ] || { echo "backend: the front door named no allowlist version" >&2; return 1; }
    echo "200 $version"
    c8s allowlist export "${to[@]}"
}

# The served allowlist the scenarios assume. The base allowlist names neither
# fixture image; "nginx" gets an any-argv entry by a signed write (`add`
# prints the entry's name), "rogue" gets none. The cluster is not the
# harness's own: an entry already naming the fixture's digest is someone
# else's, which `add` would replace and teardown delete, so setup refuses it.
# The entry admits on a node only once the TA's node delay and the plugin's
# next pull have passed, and the first scenario may write nothing more.
setup() {
    local ref digest doc wait pull
    ref="$(image_ref nginx)"
    digest="$(image_digest "$ref")"
    [ -n "$digest" ] || { echo "backend: no digest for $ref" >&2; return 1; }
    # A list an earlier teardown could not delete is this run's to clear first.
    teardown_backend || return
    # `add` names its entry after the digest's first 12 hex digits, so this
    # finds an entry of that name as well as one of that digest.
    doc="$(attested_allowlist)" || { echo "backend: the allowlist could not be read under the front door's pins" >&2; return 1; }
    if grep -qF "${digest:7:12}" <<<"$doc"; then
        echo "backend: the served allowlist already names $digest; the suite needs a cluster where no entry does" >&2
        return 1
    fi
    local added
    : >> "$written" || { echo "backend: $written cannot be written, so nothing is added" >&2; return 1; }
    added="$(al add "$digest" "$ref")" || { echo "backend: the allowlist add of $ref failed" >&2; return 1; }
    added="$(awk '$1 == "added" {print $2}' <<<"$added")"
    [ -n "$added" ] || { echo "backend: the allowlist add of $ref named no entry" >&2; return 1; }
    echo "$added" >> "$written" || { echo "backend: $added was added and not recorded: delete it by hand" >&2; return 1; }
    wait="$(seconds "$(allowlist_node_delay)")" && pull="$(seconds "$(pull_interval)")" || return
    sleep $((wait + pull))
}

# Only the listed entries still served are deleted: delete refuses an absent
# one, and someone may have cleared a leftover list's entries by hand.
teardown_backend() {
    local served listed left
    collector_remove || return
    [ -s "$written" ] || return 0
    listed="$(sort -u "$written")" || { echo "backend: $written could not be read" >&2; return 1; }
    served="$(attested_allowlist | jq -r '.workloads | keys[]')" ||
        { echo "backend: the allowlist could not be read under the front door's pins, so $written stays" >&2; return 1; }
    # grep answers 1 when none is left, which is no failure.
    left="$(grep -Fx -f <(echo "$served") <<<"$listed" || [ $? = 1 ])" || return
    # shellcheck disable=SC2086  # one argument per entry
    [ -z "$left" ] || al delete $left >/dev/null ||
        { echo "backend: the entries in $written are still served: delete them by hand" >&2; return 1; }
    rm -f "$written"
}

# The lane's one node: the first the API lists as Ready.
node_name() {
    case "$1" in
        one) kubectl get nodes -o json |
            jq -er '[.items[] | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))][0].metadata.name' ;;
        *) return $UNSUPPORTED ;;
    esac
}

# The registry digest, as allowlist entries pin it.
image_digest() { c8s allowlist inspect-image "$1" | awk '$1 == "digest:" {print $2}'; }

image_alias() { return $UNSUPPORTED; }

# The node image's own c8s image is not pullable from the harness host.
injected_image() { return $UNSUPPORTED; }

# model-server's reporter image (images/reporter), whose log the steps read
# in place of an exec (pod_read).
CONFORMANCE_IMAGES[model-server]=sha256:2f70f844a31ac3573c38d742bad0ba37d4bf1cb755b6dfdb18f2f0ca0521835f
# The collector (images/collector), which no scenario's entry names.
CONFORMANCE_IMAGES[collector]=sha256:b7d0ce6c502a7632f258dcc7c5f43fa49b57bfade673f866c9306b1bd0a39bed

# The node image keeps its state on encrypted scratch (docs/node-image.md).
scratch_encrypted() { echo yes; }

# The lane's allowlist URL is the router on the guest's public address: the
# c8s CLI's signed writes and raw reads reach the TA through its built-in
# allowlist route, which forwards the /allowlist routes unchanged. The
# operator's credential may neither exec, port-forward nor write in $NS, and
# a pod the run keeps is a mesh member whose traffic to the TA is dropped,
# so the TA's other routes are sent from here to the TA VM itself, as is
# the TA's own serving certificate read. The launch bundle's key is the run's
# operator key; the token minter is built from the checkout on first use, with
# the Go toolchain that built the CLI.
ta_url() { echo "${C8S_ALLOWLIST_URL%/}"; }

# shellcheck disable=SC2154  # measurement_args: set by ta_measurement_args above
# The served document, read under the front door's pins.
attested_allowlist() {
    c8s allowlist export --url "$C8S_ALLOWLIST_URL" "${measurement_args[@]}"
}

# A replica set takes allowlist and route manifest writes as chain entries and
# answers the route's own with 409, so a scenario's write over the route is
# unsupported there, whichever address it is sent to.
route_takes_no_write() {
    case "$2" in
        /allowlist | /allowlist/* | /routes) [ "$1" != GET ] && ta_replica_set ;;
        *) return 1 ;;
    esac
}
ta_request() {
    if route_takes_no_write "$@"; then return "$UNSUPPORTED"; fi
    case "$2" in
        /allowlist | /allowlist/*) http_request "$(ta_url)" "$@" ;;
        *) ta_pod_request "$@" ;;
    esac
}
# The TA itself, which answers the harness host on a listener of its own. It
# is the address an injected client dials too.
ta_vm_url() { echo "${C8S_TA_URL%/}"; }
ta_pod_url() { ta_vm_url; }
# ta_pod_request <method> <route> [body-file] [authorization] [client-cert] [client-key] [header...]
ta_pod_request() { local url; url="$(ta_vm_url)" || return; http_request "$url" "$@"; }
# A plain read goes to ta_plain_url, as common.sh's ta_read sends it.
eval "any_$(declare -f ta_read)"
ta_read() {
    local path
    [ "${2:-}" != plain ] || { any_ta_read "$@"; return; }
    path="$(ta_document_path "$1")" || return
    ta_request GET "$path"
}
# The router's public address: C8S_ROUTER_URL, else the front door where that
# is the router. Where the front door is the TA and no router is named, what
# asks the router is unsupported.
router_url() {
    if [ -n "${C8S_ROUTER_URL:-}" ]; then echo "${C8S_ROUTER_URL%/}"; return; fi
    ! front_door_is_ta || return "$UNSUPPORTED"
    echo "${C8S_ALLOWLIST_URL%/}"
}
# The leaf, the first certificate curl's %{certs} lists for the chain.
ta_serving_cert() { local url; url="$(ta_vm_url)" || return; serving_cert "$url"; }
# No node shell, so the plugin's health socket is out of reach.
applied_version() { return "$UNSUPPORTED"; }
ta_block() { return "$UNSUPPORTED"; }
ta_unblock() { return "$UNSUPPORTED"; }
ta_relay_block() { return "$UNSUPPORTED"; }
ta_relay_unblock() { return "$UNSUPPORTED"; }
# The lane started the TA pinning the launch bundle's key, the one
# operator_key names.
operator_keys() { echo yes; }
operator_key() { echo "$C8S_OPERATOR_KEY"; }
scratch() { echo "${SUITE_RESULTS:-${TMPDIR:-/tmp}}"; }
# tool_bin NAME PACKAGE: the tool, built from this checkout on every call
# (Go's build cache makes an unchanged build cheap) into this account's cache
# directory, since the tools are handed the operator key. Not scratch, which
# can be a shared /tmp where another account could own or swap the name; a
# directory another account could write is refused, never run from.
tool_bin() {
    local dir bin p uid
    dir="${XDG_CACHE_HOME:-$HOME/.cache}/c8s-conformance-tools"
    (umask 077 && mkdir -p "$dir") 2>/dev/null || true
    if [ ! -d "$dir" ] || [ -L "$dir" ] || [ ! -O "$dir" ] ||
        [ -n "$(find "$dir" -maxdepth 0 \( -perm -g=w -o -perm -o=w \))" ]; then
        echo "$dir: not a directory only this account owns and can write" >&2
        return 1
    fi
    # Nor one another account could rename away: every directory above it,
    # resolved, is this account's or root's, and none other can write unless sticky.
    dir="$(cd -P "$dir" && pwd -P)" || return 1
    bin="$dir/$1" p="$dir"
    uid="$(id -u)"
    while p="${p%/*}"; [ -n "$p" ]; do
        if [ -n "$(find "$p" -maxdepth 0 \( ! -user "$uid" ! -user 0 \) -o \( \( -perm -g=w -o -perm -o=w \) ! -perm -1000 \))" ]; then
            echo "$p: another account could replace $dir under it (chmod go-w, or set XDG_CACHE_HOME)" >&2
            return 1
        fi
    done
    command -v go >/dev/null || return "$UNSUPPORTED"
    go build -C "$C8S_ROOT" -o "$bin" "$2" >&2 || return 1
    echo "$bin"
}
optoken_bin() { tool_bin optoken ./test/integration/cluster/optoken; }

# The TA's own listener over http://.
ta_plain_url() { local url; url="$(ta_vm_url)" || return; echo "${url/https:/http:}"; }

# What the TA runs with cannot be read here (ta_arg), so the delay is the
# TA's default unless the run names the one its launch set.
allowlist_node_delay() { echo "${C8S_ALLOWLIST_NODE_DELAY:-90s}"; }

# The node launch digests the TA admits: those of C8S_NODE_MEASUREMENTS_CONFIG
# when the run names one, else the endpoint pin where the front door is the
# router, which runs on a node. Where the front door is the TA, the endpoint
# pin is the TA's own launch digest and says nothing of a node.
ta_pins() {
    if [ -n "${C8S_NODE_MEASUREMENTS_CONFIG:-}" ]; then
        jq -r '.measurements[] | .measurement // .mrtd // empty' "$C8S_NODE_MEASUREMENTS_CONFIG"
    elif front_door_is_ta; then
        return "$UNSUPPORTED"
    elif [ -n "${C8S_MEASUREMENTS:-}" ]; then
        printf '%s\n' "$C8S_MEASUREMENTS" | tr ',' '\n'
    elif [ -n "${C8S_MEASUREMENTS_CONFIG:-}" ]; then
        jq -r '.measurements[] | .measurement // .mrtd // empty' "$C8S_MEASUREMENTS_CONFIG"
    else
        echo "backend: neither C8S_MEASUREMENTS nor C8S_MEASUREMENTS_CONFIG names the TA's pins" >&2
        return 1
    fi
}

# Reconfiguring or stopping node services, and searching the node, need a
# shell on it. The TA VM is outside the cluster and outside the operator's
# reach, so it cannot be restarted with other flags.
ta_restart_with() { return "$UNSUPPORTED"; }

# ta_arg <flag>: the value the TA runs with, named from the release rather
# than read from the TA, and only with C8S_TA_GUEST=release: the TA runs the
# ta-guest image of the release this checkout is. Its unit fixes some flags;
# the rest keep the default the release's c8s CLI prints. Any other TA (one
# under Kata runs its operator's command) answers unsupported, as does a
# secrets quota on a replica set, whose store generates no secret. That
# includes a TA whose ha block names one endpoint: it keeps the quota, but
# /ha/status does not tell it apart, so its quota scenario skips. Empty for
# a flag with no default printed.
ta_arg() {
    local unit="$C8S_ROOT/images/ta-guest/ta/mkosi.extra/etc/systemd/system/ta.service" v
    [ "${C8S_TA_GUEST:-}" = release ] && [ -r "$unit" ] || return "$UNSUPPORTED"
    case "$1" in secrets-max-paths*) ! ta_replica_set || return "$UNSUPPORTED" ;; esac
    v="$(sed -nE "s/^[[:space:]]*--$1=([^[:space:]\\\\]+).*/\1/p" "$unit" | tail -1)"
    [ -n "$v" ] || v="$(c8s ta --help 2>&1 | sed -nE "s/^[[:space:]]*--$1 .*\(default ([^)]+)\)\$/\1/p" | tail -1)"
    printf '%s\n' "$v"
}
attestation_service_stop() { return "$UNSUPPORTED"; }
attestation_service_start() { return "$UNSUPPORTED"; }
private_keys() { return "$UNSUPPORTED"; }
# No namespace the mesh exempts (exempt_namespace), so a requester is always a
# mesh member whose TA requests leave from the backend, not its own pod — the
# TA never sees the requester's own address as the source. (The IP-SAN
# scenarios that turn binding on skip earlier here anyway, on ta_restart_with.)
requester_source_is_own_address() { return "$UNSUPPORTED"; }

# The node's local attestation service, over the socket the plugin binds into
# the requester (the webhook rebases a unix:// attestation-api URL under
# that directory for the requesters it injects). A chosen launch digest
# would need a second TEE. Where the operator runs outside the cluster its
# arguments are not read, and the URL is the one the webhook gave the
# requester's own credential client.
# attestation_socket <ns> <pod>
attestation_socket() {
    local url
    url="$(operator_arg attestation-api-url 2>/dev/null)" && [ -n "$url" ] ||
        url="$(kubectl -n "$1" get pod "$2" -o json | jq -r '[.spec.initContainers[]?, .spec.containers[] | .args[]?
            | select(startswith("--attestation-api-url=")) | ltrimstr("--attestation-api-url=")][0] // empty')"
    case "$url" in
        unix://*) echo "/run/c8s/workload-claims/$(basename "${url#unix://}")" ;;
        *) return "$UNSUPPORTED" ;;
    esac
}

# One agent round trip takes the quote and then reads the node's
# measured-policy journal beside the socket, so the journal never lags the
# quote and the challenge loses no second round trip: the status, the answer
# as base64, then the journal.
evidence() {
    local socket body script out rc=0 status answer journal
    socket="$(attestation_socket "$1" "$2")" || return
    body="$(mktemp)"
    jq -n --arg rd "$3" '{report_data: $rd}' >"$body"
    script="$(embed "$body" /tmp/.agent-body)"
    rm -f "$body"
    script+="s=\$(curl $(shq -sk --max-time 30 -o /tmp/.agent-evidence -w '%{http_code}' \
        -H 'Content-Type: application/json' --data-binary @/tmp/.agent-body \
        --unix-socket "$socket" -X POST http://localhost/attest)); echo \"\$s\"; "
    script+="base64 /tmp/.agent-evidence 2>/dev/null | tr -d '\n'; echo; "
    script+="f=$(shq "$(dirname "$socket")/measured-policies"); [ ! -e \"\$f\" ] || cat \"\$f\""
    out="$(agent_run "$1" "$2" "$REQUESTER_CONTAINER" "$script")" || rc=$?
    [ "$rc" != "$UNSUPPORTED" ] || return "$UNSUPPORTED"
    [ "$rc" = 0 ] || { echo "backend: evidence in $1/$2 exited $rc: $out" >&2; return 1; }
    status="$(sed -n 1p <<<"$out")"
    answer="$(sed -n 2p <<<"$out" | base64 -d 2>/dev/null)" || answer=""
    journal="$(tail -n +3 <<<"$out")"
    [ "$status" = 200 ] || { echo "backend: attestation service: $status $answer" >&2; return 1; }
    jq -c --arg j "$journal" '. + {measured_policies: $j}' <<<"$answer"
}

evidence_signed() { echo yes; }

# The node image's confos-pod-exec policy closes pod exec for every
# principal, so a command reaches a pod through its own annotations instead
# (agent_run below).
pod_exec() { echo agent; }

# A pod whose first container runs an argv the harness chose (the steps mark
# it c8s-conformance/harness-argv) runs an agent there, in place of the
# placeholder `sleep 3600` or beside anything else: it reads three annotations
# from a downward-API volume, which the kubelet rewrites when the pod is
# patched, runs the command they carry and prints its combined output and
# status to the container log. Where the third names an address ("The
# collector" below) it posts them there too, with the image's curl or wget;
# agent_run asks that of no pod whose image has neither.
AGENT=c8s-conformance/agent
AGENT_DIR=/run/c8s-conformance-agent
# shellcheck disable=SC2016  # expands in the pod
AGENT_SCRIPT='last=0
while :; do
    s=$(cat '"$AGENT_DIR"'/seq 2>/dev/null)
    if [ -n "$s" ] && [ "$s" != 0 ] && [ "$s" != "$last" ]; then
        last=$s
        # Read with the command, before it runs: a later one changes them.
        to=$(sed -n 1p '"$AGENT_DIR"'/to 2>/dev/null); key=$(sed -n 2p '"$AGENT_DIR"'/to 2>/dev/null)
        sh '"$AGENT_DIR"'/cmd > /tmp/.agent-out 2>&1
        echo "$? $(base64 < /tmp/.agent-out | tr -d "\n")" > /tmp/.agent-answer
        echo "agent $s $(cat /tmp/.agent-answer)"
        echo "$({ printf %s "$key"; cat /tmp/.agent-answer; printf %s "$key"; } | sha256sum | cut -d" " -f1) $(cat /tmp/.agent-answer)" > /tmp/.agent-post
        for _ in 1 2 3; do
            [ -n "$to" ] || break
            if command -v curl >/dev/null; then curl -sf -m 20 -o /dev/null --data-binary @/tmp/.agent-post "$to"
            else wget -q -T 20 -O /dev/null --post-file /tmp/.agent-post "$to"; fi && break
            /bin/sleep 2
        done
    fi
    /bin/sleep 1
done'

manifest_filter() { agent_wrap | discovery_wrap; }

# A pod carrying a workload ID whose first container the agent runs in, or
# whose first container's mounts no entry restricts (c8s-conformance/mounts-free),
# also asks its credential client for the discovery document (the webhook's
# c8s-discovery annotations), which carries the leaf, and mounts the volume
# the client writes it into, so pod_cert_file can read the leaf of a pod
# whose certificate volume no readable container may mount. The volume is a
# memory-backed emptyDir, the one kind the client's pinned mount table admits
# there; the URL the document names is not served, as nothing reads it.
DISCOVERY_VOLUME=c8s-conformance-discovery
DISCOVERY_MOUNT=/run/c8s-conformance-discovery
discovery_wrap() {
    jq -c --arg a "$AGENT" --arg v "$DISCOVERY_VOLUME" --arg dir "$DISCOVERY_MOUNT" '
        if (.metadata.annotations[$a] == "yes" or .metadata.annotations["c8s-conformance/mounts-free"] == "yes")
            and .metadata.annotations["confidential.ai/cw"] != null then
            .metadata.annotations += {
                "confidential.ai/c8s-discovery-volume": $v,
                "confidential.ai/c8s-discovery-out": "/run/c8s/discovery/discovery.json",
                "confidential.ai/c8s-discovery-ta-cert-url": "/.well-known/c8s/ta-cert.pem",
                "confidential.ai/c8s-discovery-public-tls-mode": "ta"}
            | .spec.containers[0].volumeMounts += [{name: $v, mountPath: $dir, readOnly: true}]
            | .spec.volumes += [{name: $v, emptyDir: {medium: "Memory"}}]
        else . end'
}

# The requester is a mesh member here (exempt_namespace below), so the steps
# send only its requests to the node's sockets from inside the pod, by curl
# through its agent; its TA requests leave from here (ta_pod_request).
requester_request() {
    agent_curl "$1" "$2" "$REQUESTER_CONTAINER" "${5:-}" "" "" -X "$3" ${6:+--unix-socket "$6"} "$4"
}

# agent_curl <ns> <pod> <container> <body-file> <client-cert> <client-key> <curl args...>:
# curl through the pod's agent, printing the status (000 when nothing
# answered), then the body. The files travel in the command, as the agent
# has no stdin; empty ones are omitted.
agent_curl() {
    local ns="$1" pod="$2" container="$3" body="$4" cert="$5" key="$6" script="" resp rc=0
    shift 6
    local -a opts=(-sk --max-time 30 -w '\n%{http_code}')
    if [ -n "$body" ]; then
        script+="$(embed "$body" /tmp/.agent-body)"
        opts+=(-H 'Content-Type: application/json' --data-binary @/tmp/.agent-body)
    fi
    if [ -n "$cert" ]; then
        script+="$(embed "$cert" /tmp/.agent-cert)$(embed "$key" /tmp/.agent-key)"
        opts+=(--cert /tmp/.agent-cert --key /tmp/.agent-key)
    fi
    script+="curl $(shq "${opts[@]}" "$@")"
    resp="$(agent_run "$ns" "$pod" "$container" "$script")" || rc=$?
    [ "$rc" != "$UNSUPPORTED" ] || return "$UNSUPPORTED"
    # A curl that answered nothing still prints status 000; anything else
    # without a status line is the agent's or the script's own failure.
    if [ "$rc" != 0 ] && ! [[ "${resp##*$'\n'}" =~ ^[0-9]{3}$ ]]; then
        echo "backend: curl in $ns/$pod ($((${#script} / 1024)) KiB of script) exited $rc: $resp" >&2
        return 1
    fi
    echo "${resp##*$'\n'}"
    printf '%s\n' "${resp%$'\n'*}"
}

# embed <file> <path>: a command writing the file's bytes at path in the pod.
embed() { echo "echo $(base64 < "$1" | tr -d '\n') | base64 -d > $2; "; }

# shq <word...>: each word single-quoted for a POSIX sh.
shq() { local w; for w in "$@"; do printf "'%s' " "${w//\'/\'\\\'\'}"; done; }

agent_wrap() {
    jq -c --arg a "$AGENT" --arg dir "$AGENT_DIR" --arg script "$AGENT_SCRIPT" --arg q "'" '
        if .metadata.annotations["c8s-conformance/harness-argv"] == "yes" then
            .metadata.annotations += {($a): "yes", ($a + "-seq"): "0", ($a + "-cmd"): "", ($a + "-to"): ""}
            | .spec.containers[0].command |= (if . == ["sleep", "3600"] then ["sh", "-c", $script]
                else ["sh", "-c", "(" + (map(@sh) | join(" ")) + ") & " + $script] end)
            | .spec.containers[0].volumeMounts += [{name: "c8s-conformance-agent", mountPath: $dir, readOnly: true}]
            | .spec.volumes += [{name: "c8s-conformance-agent", downwardAPI: {items: [
                {path: "seq", fieldRef: {fieldPath: ("metadata.annotations[" + $q + $a + "-seq" + $q + "]")}},
                {path: "cmd", fieldRef: {fieldPath: ("metadata.annotations[" + $q + $a + "-cmd" + $q + "]")}},
                {path: "to", fieldRef: {fieldPath: ("metadata.annotations[" + $q + $a + "-to" + $q + "]")}}]}}]
        else . end'
}

# The collector. Where the API server reaches no kubelet, a pod's agent
# cannot answer through the container log, and the mesh lets nothing out of a
# member pod but to another member. So the agent posts its answer to a
# collector, a member pod of the harness's own (images/collector), and the
# harness reads it through a route of the router, with a token only this run
# holds. Made on the first answer that needs it and kept for the run: its
# entry, its pod and its route are the harness's, and teardown removes them.
# It needs the router's address (router_url); without one what reads from a
# pod stays unsupported.
COLLECTOR_NS=c8s-conformance-collector
COLLECTOR_ENTRY=conformance-collector
COLLECTOR_HOST=collector.c8s-conformance.test
COLLECTOR_PORT=40444
# The namespace is the harness's only where it carries this label: one of the
# name that does not is left alone.
COLLECTOR_LABEL=c8s-conformance/collector
# The run's tokens: beside the results, never in them, as a lane uploads those.
collector="${TMPDIR:-/tmp}/${written##*/}"; collector="${collector/entries/collector}"

# rt <c8s routes arguments...>: a route write or read at the TA itself, as the
# router relays none.
rt() {
    local -a to=("${measurement_args[@]}")
    # The TA's own pin where one is given: the front door's may be a router's,
    # which the CLI refuses at the TA, as it does a bare launch digest.
    [ -z "${C8S_TA_PIN:-}" ] || to=(--image-policy-file "$C8S_TA_PIN")
    c8s routes "$@" --url "$(ta_vm_url)" "${to[@]}"
}

# A replica set takes a route manifest as a chain entry, which `c8s routes put`
# writes. The collector's host, where the stored manifest routes it, is kept,
# so a scenario's manifest does not cut off the agents' answers.
routes_put() {
    local merged rc=0
    ta_replica_set || return "$UNSUPPORTED"
    merged="$(mktemp "$(scratch)/routes.XXXXXX")" || return
    routes_keep_collector "$1" "$merged" &&
        rt put "$merged" --operator-key "$C8S_OPERATOR_KEY" >&2 || rc=$?
    rm -f "$merged"
    return "$rc"
}

# routes_keep_collector <manifest-file> <out>: the manifest with the
# collector's host routed as the stored manifest routes it. Only a store the
# TA says is empty is read as one: a failed read could hide the collector's
# route, so it fails. A read is tried five times, 3s apart, so a brief loss of
# quorum fails no write here.
routes_keep_collector() {
    local stored err rc=0 try
    stored="$(mktemp "$(scratch)/routes-stored.XXXXXX")" || return
    for try in 1 2 3 4 5; do
        if err="$(rt show --raw 2>&1 >"$stored")"; then
            rc=0; break
        elif grep -qF 'no route manifest stored' <<<"$err"; then
            echo '{}' >"$stored"; rc=0; break
        fi
        rc=1
        [ "$try" = 5 ] || sleep "${ROUTES_READ_PAUSE:-3}"
    done
    [ "$rc" = 0 ] || echo "backend: the stored routes were not read: $err" >&2
    if [ "$rc" = 0 ]; then
        jq -c --arg h "$COLLECTOR_HOST" --slurpfile s "$stored" \
            '$s[0].hosts[$h] as $c | if $c != null and .hosts[$h] == null then .hosts[$h] = $c else . end' "$1" >"$2" || rc=$?
    fi
    rm -f "$stored"
    return "$rc"
}

# A replica set's entries the c8s CLI would not sign are sent with
# tools/chain-entry, built like optoken (tool_bin); it reads the chain
# from the genesis the run pins, over the TA's attested address. A route
# manifest keeps the collector's host, as routes_put's does, so an entry a
# replica wrongly took would not cut off the agents' answers.
chain_entry_bin() { tool_bin chain-entry ./test/conformance/tools/chain-entry; }
chain_entry() {
    local cmd="$1" bin pin merged rc=0
    ta_replica_set || return "$UNSUPPORTED"
    : "${C8S_TA_GENESIS:?the genesis hash of the replica set, which its chain entries are checked against}"
    bin="$(chain_entry_bin)" && pin="$(ta_pin)" || return
    shift
    local -a to=(--url "$(ta_vm_url)" --image-policy-file "$pin" --genesis "$C8S_TA_GENESIS" --operator-key "$C8S_OPERATOR_KEY")
    case "$cmd" in
        head) "$bin" head "${to[@]}" ;;
        resubmit) "$bin" resubmit "${to[@]}" --seq "$1" ;;
        submit)
            local -a args=(--type "$1" --fault "$2" --payload "$3")
            [ -z "${4:-}" ] || args+=(--signature-of "$4")
            [ "$1" = routes ] || { "$bin" submit "${to[@]}" "${args[@]}"; return; }
            merged="$(mktemp "$(scratch)/routes-entry.XXXXXX")" || return
            routes_keep_collector "$3" "$merged" && args[5]="$merged" &&
                "$bin" submit "${to[@]}" "${args[@]}" || rc=$?
            rm -f "$merged"
            return "$rc"
            ;;
        *) echo "backend: chain_entry: unknown command '$cmd'" >&2; return 2 ;;
    esac
}

# collector_get <id>: the answer posted under the ID, failing while there is
# none; with no ID, whether the router serves the collector's route. The
# router's leaf is not verified here, as in every read of the router.
collector_get() {
    local url token
    url="$(router_url)" && token="$(sed -n 2p "$collector")" || return
    curl -sfk --max-time 30 -H "Host: $COLLECTOR_HOST" -H "Authorization: Bearer $token" "$url/answers/${1:-}"
}

# collector_address: where a pod posts an answer, less the answer's ID,
# making the collector first where this run has none. Unsupported where no
# router address is known.
collector_address() {
    # Made once a run: a making that failed is not tried again.
    [ ! -e "$collector.failed" ] || { echo "backend: the collector could not be made earlier in this run" >&2; return 1; }
    if [ ! -s "$collector" ]; then
        collector_make >&2 || { local rc=$?; [ "$rc" = "$UNSUPPORTED" ] || : > "$collector.failed"; return "$rc"; }
    fi
    sed -n 1p "$collector"
}
# collector_namespace: whose the collector's namespace is: "ours", "theirs" or "none".
collector_namespace() {
    local json
    json="$(kubectl get namespace "$COLLECTOR_NS" --ignore-not-found -o json)" || return
    jq -rn --arg l "$COLLECTOR_LABEL" --argjson ns "${json:-null}" \
        'if $ns == null then "none" elif $ns.metadata.labels[$l] == "yes" then "ours" else "theirs" end'
}
collector_make() {
    local node image digest read write keys ip wait pull _
    local -a stored argv
    router_url >/dev/null || return "$UNSUPPORTED"
    image="$(image_ref collector)" || return
    digest="$(image_digest "$image")" && [ -n "$digest" ] ||
        { echo "backend: no digest for the collector's image" >&2; return 1; }
    [ "$(collector_namespace)" = none ] ||
        { echo "backend: namespace $COLLECTOR_NS exists and this run did not make it" >&2; return 1; }
    node="$(node_name one)" || return
    read="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" && write="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" || return
    argv=("$COLLECTOR_PORT" "$(printf %s "$read" | sha256sum | cut -d' ' -f1)" "$(printf %s "$write" | sha256sum | cut -d' ' -f1)")
    jq -n --arg d "$digest" --arg i "$image" '{initContainers: [], containers: [{digest: $d, image: $i,
        command: {policy: "exact", argv: ["c8s-collect"]}, args: {policy: "exact", argv: $ARGS.positional},
        mounts: {policy: "any"}, env: {policy: "any"}}]}' --args "${argv[@]}" > "$(scratch)/collector-entry.json" || return
    echo "$COLLECTOR_ENTRY" >> "$written" || return
    allowlist_replace "$COLLECTOR_ENTRY" "$(scratch)/collector-entry.json" ||
        { echo "backend: the collector's entry was not written" >&2; return 1; }
    wait="$(seconds "$(allowlist_node_delay)")" && pull="$(seconds "$(pull_interval)")" || return
    sleep $((wait + 2 * pull))
    jq -n --arg n "$COLLECTOR_NS" --arg l "$COLLECTOR_LABEL" \
        '{apiVersion: "v1", kind: "Namespace", metadata: {name: $n, labels: {($l): "yes"}}}' |
        kubectl create -f - >/dev/null || return
    render_pod --annotation "confidential.ai/cw=$COLLECTOR_ENTRY" -- collector "$COLLECTOR_NS" "$node" "$image" \
        c8s-collect "${argv[@]}" | kubectl apply -f - >/dev/null || return
    kubectl -n "$COLLECTOR_NS" wait pod/collector --for=condition=Ready --timeout=180s >/dev/null ||
        { echo "backend: the collector did not become ready" >&2; return 1; }
    ip="$(kubectl -n "$COLLECTOR_NS" get pod collector -o jsonpath='{.status.podIP}')" && [ -n "$ip" ] || return
    case "$ip" in *:*) ip="[$ip]" ;; esac
    # The first route of a cluster starts its manifest; a later one re-signs
    # the stored routes, which it verifies against the run's operator key.
    keys="$(scratch)/collector-operator.pub"
    openssl pkey -in "$C8S_OPERATOR_KEY" -pubout -out "$keys" 2>/dev/null || return
    stored=(--operator-keys "$keys")
    rt show >/dev/null 2>&1 || stored=(--new)
    # /answers/ alone: a post goes to /posts/, which no route reaches.
    rt add "${stored[@]}" --operator-key "$C8S_OPERATOR_KEY" --host "$COLLECTOR_HOST" --path /answers/ \
        --workload "$COLLECTOR_ENTRY" --address "$ip:$COLLECTOR_PORT" >&2 ||
        { echo "backend: the collector's route was not written" >&2; return 1; }
    (umask 077 && printf 'http://%s:%s/posts/%s\n%s\n' "$ip" "$COLLECTOR_PORT" "$write" "$read" > "$collector") || return
    # The router applies the manifest on its next pull.
    for _ in $(seq 60); do
        ! collector_get || return 0
        sleep 3
    done
    echo "backend: the router does not serve the collector's route" >&2
    return 1
}

# collector_remove: the collector's route and pod; its entry is in $written.
# Kept, with what this run knows of it, while the route is not known to be gone.
collector_remove() {
    local keys shown whose
    whose="$(collector_namespace)" || return
    [ -e "$collector" ] || [ "$whose" = ours ] || { rm -f "$collector.failed"; return 0; }
    keys="$(scratch)/collector-operator.pub"
    openssl pkey -in "$C8S_OPERATOR_KEY" -pubout -out "$keys" 2>/dev/null || return
    if shown="$(rt show 2>&1)"; then
        ! grep -qF "$COLLECTOR_HOST" <<<"$shown" ||
            rt rm --operator-keys "$keys" --operator-key "$C8S_OPERATOR_KEY" --host "$COLLECTOR_HOST" --path /answers/ >&2 ||
            { echo "backend: the collector's route is still stored: remove it by hand" >&2; return 1; }
    elif ! grep -qF 'no route manifest stored' <<<"$shown"; then
        echo "backend: the stored routes were not read, so the collector stays: $shown" >&2
        return 1
    fi
    [ "$whose" != ours ] || kubectl delete namespace "$COLLECTOR_NS" --ignore-not-found --wait=false >/dev/null || return
    rm -f "$collector" "$collector.failed"
}

# The agent and the reporter answer through the container log, which the API
# server fetches from the node's kubelet. Where a cluster's API server reaches
# no node, a log read fails at the dial and what reads from a pod is
# unsupported. Asked on every read, so a dial that failed once skips one read.
node_reach() {
    local err
    # Not a pipeline: under pipefail the failed read would hide the match.
    err="$(kubectl -n "$1" logs "$2" -c "$3" --tail=1 2>&1 >/dev/null)" || true
    kubelet_undialled "$err" || return 0
    echo "backend: the API server reaches no kubelet, so nothing is read from $1/$2" >&2
    return 1
}

# agent_run <ns> <pod> <container> <script>: the sh script's combined output,
# and its status as ours. The agent runs in the first container alone, so
# another named container answers unsupported, as does a pod without the agent; 1 when
# the agent has not answered in 90s, longer than the kubelet's resync of the
# volume should it miss a patch.
agent_run() {
    local ns="$1" pod="$2" want="$3" script="$4" pod_json seq line container rc out deadline patch post="" key got
    pod_json="$(kubectl -n "$ns" get pod "$pod" -o json 2>/dev/null)" || return "$UNSUPPORTED"
    [ "$(jq -r --arg a "$AGENT" '.metadata.annotations[$a] // empty' <<<"$pod_json")" = yes ] || return "$UNSUPPORTED"
    container="$(jq -r '.spec.containers[0].name' <<<"$pod_json")"
    [ -z "$want" ] || [ "$want" = "$container" ] || return "$UNSUPPORTED"
    # An ID no one can guess: it names the answer at the collector.
    seq="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    if ! node_reach "$ns" "$pod" "$container"; then
        # The reporter image carries no HTTP client for the agent to post with.
        [[ "$(jq -r '.spec.containers[0].image' <<<"$pod_json")" != *"${CONFORMANCE_IMAGES[model-server]}" ]] || return "$UNSUPPORTED"
        post="$(collector_address)" || return
        key="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
        post+="/$seq"$'\n'"$key"
    fi
    # Through a patch file: a request body makes the script larger than one
    # command-line argument may be (128 KiB on Linux).
    patch="$(mktemp)"
    printf '%s' "$script" |
        jq -Rs --arg a "$AGENT" --arg seq "$seq" --arg to "$post" \
            '{metadata: {annotations: {($a + "-cmd"): ., ($a + "-seq"): $seq, ($a + "-to"): $to}}}' > "$patch"
    rc=0
    kubectl -n "$ns" patch pod "$pod" --type merge --patch-file "$patch" >/dev/null || rc=$?
    rm -f "$patch"
    [ "$rc" = 0 ] || return "$rc"
    deadline=$(($(date +%s) + 90))
    if [ -n "$post" ]; then
        until got="$(collector_get "$seq")"; do
            [ "$(date +%s)" -lt "$deadline" ] || { echo "backend: the agent in $ns/$pod posted no answer within 90s" >&2; return 1; }
            sleep 1
        done
        # The read of the router is unverified, so the answer is the agent's only
        # where it carries the hash keyed by this command's key, which went to the
        # pod through the Kubernetes API alone.
        [ "${got%% *}" = "$({ printf %s "$key"; printf '%s\n' "${got#* }"; printf %s "$key"; } | sha256sum | cut -d' ' -f1)" ] ||
            { echo "backend: the answer read for $ns/$pod is not its agent's" >&2; return 1; }
        line="agent $seq ${got#* }"
    else
        # The log only grows; read no further back than the deadline reaches.
        until line="$(kubectl -n "$ns" logs "$pod" -c "$container" --since=100s 2>/dev/null | grep "^agent $seq " | tail -1)" && [ -n "$line" ]; do
            [ "$(date +%s)" -lt "$deadline" ] || { echo "backend: the agent in $ns/$pod did not answer within 90s" >&2; return 1; }
            # A container that had not started when asked above shows the dial only now.
            node_reach "$ns" "$pod" "$container" || return "$UNSUPPORTED"
            sleep 1
        done
    fi
    read -r _ _ rc out <<<"$line"
    printf '%s' "${out:-}" | base64 -d
    return "$rc"
}

# pod_read <ns> <pod> <container> <file|fstype> <path>: the file as base64,
# or the directory's filesystem type, failing while absent. A pod with the
# agent runs the read; one whose first container runs a reporter image
# (image_ref model-server) as sleep, with no init container of the scenario's to
# hold it back, printed it to its log, the key never; any other pod is unsupported.
pod_read() {
    local ns="$1" pod="$2" container="$3" kind="$4" path="$5" spec line
    spec="$(kubectl -n "$ns" get pod "$pod" -o json 2>/dev/null)" || return "$UNSUPPORTED"
    if [ "$(jq -r --arg a "$AGENT" '.metadata.annotations[$a] // empty' <<<"$spec")" = yes ]; then
        case "$kind" in
            file) agent_run "$ns" "$pod" "$container" "[ -f $(shq "$path") ] && base64 < $(shq "$path") | tr -d '\n'" ;;
            fstype) agent_run "$ns" "$pod" "$container" "stat -f -c %T $(shq "$path")" ;;
        esac
        return
    fi
    read -r image container argv0 blocked < <(jq -r '
        (.spec.containers[0] | "\(.image) \(.name) \(((.command // []) + (.args // []))[0] // "-")"),
        ([.spec.initContainers[]? | select(.restartPolicy != "Always" and (.name | startswith("c8s-") | not))] | length)
    ' <<<"$spec" | paste -sd' ' -)
    [ "$image" = "$(image_ref model-server)" ] && [ "${argv0##*/}" = sleep ] && [ "$blocked" = 0 ] &&
        [ "$path" != "$CERT_VOLUME_PATH/tls.key" ] || return "$UNSUPPORTED"
    node_reach "$ns" "$pod" "$container" || return "$UNSUPPORTED"
    line="$(kubectl -n "$ns" logs "$pod" -c "$container" 2>/dev/null | grep -F "c8s-report $kind $path " | tail -1)"
    [ -n "$line" ] || { echo "backend: the reporter in $ns/$pod has printed no $kind for $path" >&2; return 1; }
    echo "${line##* }"
}
pod_file() { pod_read "$1" "$2" "$3" file "$4"; }
pod_fstype() { pod_read "$1" "$2" "$3" fstype "$4"; }

# Only the platform containers mount the credential volume (the webhook's
# rejectCredentialMounts), so the chain is read from the discovery document
# the credential client writes for a pod discovery_wrap shaped, through the
# agent in its first container or from the reporter's log (pod_read):
# tls.crt alone; nothing while the document is absent, as pod_cert_file
# answers elsewhere. The key never leaves the pod.
pod_cert_file() {
    local out rc=0
    [ "$3" = tls.crt ] || return "$UNSUPPORTED"
    kubectl -n "$1" get pod "$2" -o json 2>/dev/null |
        jq -e --arg d "$DISCOVERY_MOUNT" '.spec.containers[0].volumeMounts // [] | any(.mountPath == $d)' >/dev/null ||
        return "$UNSUPPORTED"
    out="$(pod_file "$1" "$2" "" "$DISCOVERY_MOUNT/discovery.json" 2>/dev/null)" || rc=$?
    case "$rc" in
        0) base64 -d <<<"$out" | jq -r '.ta_tls.certificate_pem // empty' ;;
        "$UNSUPPORTED") return "$UNSUPPORTED" ;;
    esac
}

# agent_exec <ns> <pod> <container> <argv...>: agent_run of the argv.
agent_exec() { local ns="$1" pod="$2" container="$3"; shift 3; agent_run "$ns" "$pod" "$container" "$(shq "$@")"; }

pod_sandbox_id() { return "$UNSUPPORTED"; }

# The operator's verifier on a saved leaf: 0 accepts, 2 rejects on a verdict;
# anything else means it could not judge.
relying_party() {
    local leaf="$1" ca="$2" rc=0 out pins
    shift 2
    # The lane's launch digests, pinned directly: --image-policy-file also
    # cross-checks a live TA's served set, which a saved leaf has not.
    pins="$(ta_pins | paste -sd, -)" || return
    out="$(c8s verify --from-file "$leaf" --mesh-ca "$ca" --measurements "$pins" "$@" 2>&1)" || rc=$?
    case "$rc" in
        0) echo accepts ;;
        2) echo rejects; printf '%s\n' "$out" ;;
        *) echo "backend: c8s verify exited $rc: $out" >&2; return 1 ;;
    esac
}

# From the registry, with the crane the lane installs; no node shell.
image_entrypoint() {
    command -v crane >/dev/null || return $UNSUPPORTED
    crane config "$1" | jq -r '.config | ((.Entrypoint // []) + (.Cmd // []))[]'
}

image_env() {
    command -v crane >/dev/null || return $UNSUPPORTED
    crane config "$1" | jq -r '.config | (.Env // [])[]'
}

# Signed writes through the front door's route, as kind's are, not `apply`:
# that lints against the live document and refuses an entry a broader one
# shadows, which the TA accepts and scenarios write on purpose.
#
# A TA replica set takes a write as a chain entry and answers the route's own
# write with 409. There the harness writes the whole document as a signed
# policy entry on the held head (c8s ta ha prepare-policy, submit-policy),
# which is the one write of the CLI that does not lint: upload and apply
# refuse entries the TA accepts and scenarios write on purpose. It needs
# C8S_TA_GENESIS, the replica set's genesis hash, and the TA's own pin:
# C8S_TA_PIN, or C8S_MEASUREMENTS_CONFIG where the front door is the TA.
# A scenario's own request to write over the route is unsupported.
#
# The document is read between two reads of the held head and signed only
# if they agree, on that head, so an entry never drops another write's
# change. The harness is the cluster's one writer; the document it signs is
# read from the TA under its pin (c8s allowlist export), never an open read.
ta_pin() { echo "${C8S_TA_PIN:-${C8S_MEASUREMENTS_CONFIG:?the pin of the TA: C8S_TA_PIN or C8S_MEASUREMENTS_CONFIG}}"; }
held_head() { curl -sSfk --max-time 15 "$(ta_vm_url)/ha/status" | jq -er '.held | "\(.cluster) \(.seq):\(.hash)"'; }
ta_replica_set() {
    [ "$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 "$(ta_vm_url)/ha/status")" = 200 ]
}
allowlist_request() { ta_request "$@"; }
eval "any_$(declare -f router_request)"
router_request() {
    if route_takes_no_write "$@"; then return "$UNSUPPORTED"; fi
    any_router_request "$@"
}
eval "route_$(declare -f allowlist_replace)"
allowlist_replace() {
    local name="$1" entry="${2:-}" dir doc held cluster head out pin rc unknown _
    ta_replica_set || { route_allowlist_replace "$@"; return; }
    : "${C8S_TA_GENESIS:?the genesis hash of the replica set, which its chain entries are checked against}"
    pin="$(ta_pin)" || return
    dir="$(mktemp -d "$(scratch)/policy-entry.XXXXXX")" || return
    doc="$dir/allowlist.json"
    local -a ha=(--ta-url "$(ta_vm_url)" --ta-image-policy-file "$pin"
        --genesis "$C8S_TA_GENESIS" --state-dir "$(scratch)/ta-ha")
    local -a ta=(--url "$(ta_vm_url)" --image-policy-file "$pin")
    for _ in 1 2 3 4 5; do
        held="$(held_head)" || return
        if [ -n "$entry" ]; then
            c8s allowlist export "${ta[@]}" | jq -c --arg n "$name" --slurpfile e "$entry" '.workloads[$n] = $e[0]'
        else
            c8s allowlist export "${ta[@]}" | jq -c --arg n "$name" 'del(.workloads[$n])'
        fi | (cd "$C8S_ROOT" && go run ./test/conformance/tools/allowlist-canonical) > "$doc" || return
        [ "$(held_head)" = "$held" ] || continue
        cluster="${held%% *}" head="${held#* }" out="$dir/entry.$RANDOM"
        c8s ta ha prepare-policy "${ha[@]}" --operator-key "$C8S_OPERATOR_KEY" --cluster "$cluster" --expect-head "$head" \
            --file "$doc" --policy-sha256 "$(sha256sum < "$doc" | cut -d' ' -f1)" --out "$out" >&2 || { sleep 1; continue; }
        # Status 3 leaves the entry's fate unknown: the same signed entry is
        # submitted again, and no new one is ever signed in its place.
        unknown=
        for _ in 1 2 3 4 5; do
            c8s ta ha submit-policy "${ha[@]}" --cluster "$cluster" --expect-head "$head" --file "$out" >&2 && rc=0 || rc=$?
            [ "$rc" -eq 3 ] || break
            unknown=yes
            sleep 2
        done
        [ "$rc" -ne 0 ] || { rm -rf "$dir"; return 0; }
        [ -z "$unknown" ] || break
        sleep 1
    done
    echo "backend: the policy entry for $name was not confirmed; see $dir" >&2
    return 1
}

# The base allowlist is measured into the node image and not readable without
# a shell, so answer from what it was built from: the system images pinned in
# images/node-guest/worker/image-policy.yaml.in. c8s's own component entries,
# which boot staging merges in, pin each image to its component's entrypoint,
# so they declare no image for a container of the scenario's.
base_declares() {
    if grep -qF "$2" "$C8S_ROOT/images/node-guest/worker/image-policy.yaml.in"; then echo yes; else echo no; fi
}

# The lane's components-ready assert gates the suite; here only the node's
# readiness is rechecked.
plugin_ready() {
    [ "$(kubectl get node "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" = True ]
}

node_containers() { return $UNSUPPORTED; }

# Operator scope forbids exempt namespaces.
exempt_namespace() { return "$UNSUPPORTED"; }

# No shell on the node, so its plugin cannot be stopped or started; and
# without a plugin start the plugin would ignore every allowlist a restarted
# TA serves (its versions start over), so the TA stays up too.
node_refuses() { return "$UNSUPPORTED"; }
plugin_stop() { return $UNSUPPORTED; }
plugin_start() { return $UNSUPPORTED; }
ta_restart() { return $UNSUPPORTED; }
# What the TA VM keeps across a restart is the lane's storage, which the
# harness cannot see.
ta_volatile() { return $UNSUPPORTED; }


dispatch "$@"
