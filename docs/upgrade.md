# Upgrade a cluster

Move a chart-installed C8s cluster to a new release.

Every node admits C8s's own components by image digest, and a cluster's Trust Authority (TA) —
the VM outside the cluster that serves the allowlist — reads the workload
entries its measured configuration carries only at start. So the new release's
entries reach the nodes only if you publish them through the running TA first,
which is why the steps are ordered this way
([allowlist-and-capabilities.md](allowlist-and-capabilities.md#bootstrap)).

This release reads only a TA launch file whose `schemaVersion` is `c8s-ta/v1`.
Reinstall a cluster whose TA was launched on another schema, together with its
TA: this release refuses that launch file, the TA pin and the node documents.

## Prerequisites

- The operator private key matching the public keys in the TA's measured
  configuration (`c8s ta config new --operator-keys`): the TA takes no write
  signed under any other key.
- The new release's `c8s` CLI, plus `helm`, `kubectl`, `crane`, `yq`, and
  `curl` on each node.
- The `-f` values file and flags you installed with: step 1 renders from them,
  and `nriImagePolicy.mesh.resolver` and `.clusterRanges` are in that file.
- Outbound HTTPS to AMD's key service on SEV-SNP: `c8s allowlist` verifies
  the TA's evidence itself, inside its 15s `--timeout`.
- A root shell on each node for steps 2 and 4. A measured node image has none.

## Pod CVM instance ownership

If you use the Pod CVM provider, check every provider on the Cloud account before step 1, including idle ones across clusters. Compare proposed settings with each running `config.json` (`operator.podCVMProvider.existingSecret` or `--pod-cvm-provider-config`).
For each provider, export its kubectl context as `context`. Run with Bash 4.4+, curl, jq, awk and OpenSSL beside the trusted config and credential files. Use a local copy with a verified HTTPS endpoint for the same account if the old URL uses HTTP. You need account-wide visibility, provider Secret access and permission to list Pods across namespaces. Discard partial output on failure.

```bash
set +x -euo pipefail
cfg() { jq -er "$1" config.json; }
read -r provider ns node <<<"$(cfg '[.providerID,.namespace,.nodeName] | @tsv')"
: "${provider:?}" "${ns:?}" "${node:?}"
ca=$(cfg '.cloudCAFile // ""')
token=$(jq -eRrs 'gsub("^\\s+|\\s+$"; "") | select(test("^\\S+$"))' "$(cfg .cloudTokenFile)")
page=() instances=()
for ((i=0; i<1000; i++)); do
  result=$(printf 'Authorization: Bearer %s\n' "$token" |
    curl -qgfsSG --location --max-redirs 0 --proto '=https' --tlsv1.3 ${ca:+--cacert "$ca"} \
      -H @- -H 'Api-Version: 2026-10-15' "${page[@]}" "$(cfg '.cloudURL | sub("/+$"; "")')/v1/instances")
  instances+=("$(jq -r '.items[] | [.id,.labels["podcvm-provider"],.labels["podcvm-uid"]] | @tsv' <<<"$result")")
  next=$(jq -er '.nextPageToken // ""' <<<"$result")
  [[ -n "$next" ]] || break
  page=(--data-urlencode "pageToken=$next")
done
[[ -z "$next" ]] || exit 1
kube() { kubectl --context "${context:?}" get "$@" -o json | jq -c 'if (.metadata.continue // "") != "" then error("partial list") else .items[] end'; }
records=$(kube secrets -n "$ns" -l "confidential.ai/pod-cvm-provider=$provider" |
  jq -r --arg id "$provider" '.metadata.name as $name | (try (.data["state.json"] | @base64d | fromjson) catch null) as $r |
    if $r.version == 3 and $r.providerID == $id and $r.key == $name and ($r.uid | type == "string") and (($r.assignment != null) == ($r.servingKey != null))
    then [$name,$r.uid,($r.instanceID // "-")] | @tsv else error("invalid or unsupported record " + $name) end')
printf '%s\n' "${instances[@]}" "$records"
kube pods -A --field-selector "spec.nodeName=$node" |
  jq -r '.metadata | select(.annotations["confidential.ai/pod-cvm"]=="true") | [.uid,.namespace,.name,(.deletionTimestamp // "live")] | @tsv' |
  while read -r uid podns name state; do
    key=$(printf '%s\0%s' "$provider" "$uid" | openssl dgst -sha256 -r | cut -c1-40)
    printf '%s %s/%s %s %s\n' "$key" "$podns" "$name" "$uid" "$state"
    if [[ $state == live ]] && ! awk -v key="podcvm-$key" -v uid="$uid" '$1 == key && $2 == uid { ok=1 } END { exit !ok }' <<<"$records"; then
      match=$(printf '%s\n' "${instances[@]}" | awk -F '\t' -v p="$provider" -v k="$key" '$2 FS $3 == p FS k {print "yes"}')
      if [[ -z $match ]]; then echo "$podns/$name has no record, no instance"; continue; fi
      echo "Missing live Pod record $ns/podcvm-$key" >&2; exit 1
    fi
  done
```

- **Verify ownership.** This lists the whole account. The scan filters on `label=podcvm-provider=<providerID>`. Identify unrelated instances independently. For every Pod CVM, match `podcvm-provider` to one provider and `podcvm-uid` to its Pod and Secret `podcvm-<podcvm-uid>` (first 20 SHA-256 bytes in lowercase hex). Check the recorded instance ID. Confirm any apparent absence by Secret name in the provider namespace. A missing or wrong provider label hides the instance from that provider's scan. It skips malformed allocations. Stop on errors, bad labels or uncertain ownership. A Pod waiting for capacity can have neither record nor instance. Check its status and repeat the inventory after placement settles. If a live Pod has a matching instance, preserve it and [recover its missing or unreadable record](pod-cvm-provider.md#recovery-and-teardown) first.
- **Drain before changing settings.** Drain records older than version 3 with the original provider. Stop placement and drain under the old settings before changing `providerID`, `nodeName`, `namespace`, `cloudURL` or account. Wait for the affected instances and records to disappear, then stop the old provider before applying the new settings. Shared IDs can cause one cluster to report another cluster's live instances. When changing `providerID`, choose an ID unique across the account and an unused `nodeName` in the cluster. The new provider refuses to adopt the old Node.
- **Deploy at [step 5](#5-run-the-upgrade).** The [instance scan](pod-cvm-provider.md#recovery-and-teardown) only reports candidates. For each candidate, repeat the inventory across all clusters on the account. Independently confirm which provider launched the instance and that no Pod, record or pending create still needs it. Only then delete it manually in Cloud and verify it is gone. If in doubt, preserve it.

## Flags that changed

An install from before v0.99.0 names flags this release's CLI does not take.
Steps 1 and 5 take their replacements:

| Installed with | Now |
|---|---|
| `--cvm-mode aks --hardware-platform sev-snp` | `--platform aks-snp` |
| `--cvm-mode aks --hardware-platform tdx` | `--platform aks-tdx` |
| `--cvm-mode gke --hardware-platform sev-snp` | `--platform gke-snp` |
| `--image-tag`, `--resolve-digests` | nothing |
| `--cvm-mode bare-metal` | nothing |
| nothing | `--pod-cidr <cidr>`, step 5 |

An AKS cluster on Azure CNI Overlay, the AKS default, publishes no
`spec.podCIDR` on its nodes; install refuses such a cluster unless step 5's
command names each of its pod ranges with `--pod-cidr`
([operator.md](operator.md#what-an-install-deploys)).

The `--platform` value is step 1's `<PLATFORM>`. A release CLI pins each
component to the digest the `c8s-cloud` chart of its own version stamps, so no
flag names an image; a build that is not a release renders the chart `--chart`
names ([releases.md](releases.md)). The cloud chart deploys the node services
itself, so `c8s install` installs on AKS and GKE confidential VMs alone: a
cluster of workers carries those services in its measured image
([overview.md](overview.md#cvm-modes-and-hardware-platforms)).

## Entries with exits need a pinned env

From this release, an entry that declares `egress` must pin every container's
`env` ([allowlist-entries.md](allowlist-entries.md)). The TA refuses any write
that keeps an older entry with exits and an unpinned env, and a node grants
that entry no exits. To find such entries, run `c8s allowlist export` and look
for `egress` beside an absent `env`, `any`, or a `present` matcher. Repair each
with `c8s allowlist edit <NAME>`, or remove it with `c8s allowlist delete
<NAME>`, before any other write.

## Entries with grants need a pinned env

From this release, an entry that holds a `secrets` grant must pin every
container's `env`, as an entry with exits does
([allowlist-entries.md](allowlist-entries.md#secrets)). The TA refuses any
write that keeps an older entry with a grant and an unpinned env, and releases
nothing to that entry. To find such entries, run `c8s allowlist export` and
look for `secrets` beside an absent `env`, `any`, or a `present` matcher.
Before any other write, fix all of them in one write, since a write that
repairs one keeps the others:

- To repair them, put every repaired entry in one file and run `c8s allowlist
  apply <FILE>`.
- To remove them, run `c8s allowlist delete <NAME>...` with every name.
- To do both, repair them all first, then delete the ones you remove.

A TA configuration whose `workloads` seed holds such an entry still boots, and
its entry gets no secrets. `c8s ta config new` refuses to write a new one, so
repair the same entries in the file you pass as `--workloads` before you
render a configuration with this release.

## Unencrypted volumes need the whole release

A volume built with `c8s volume create --unencrypted` mounts as `verified`
storage, which every `data` rule, existing ones included, now admits
([volumes.md](volumes.md#the-mount-policy)). An older TA matches no entry to
that evidence, so the pod's certificate names no workload and it gets no
secret; an older node refuses the container; an older volumed refuses the
volume's key blob. Each fails closed.
Finish this upgrade on the TA, every node image and the chart before a pod
opens one. Stop the pods holding one before rolling volumed back: an older
volumed cannot adopt the mapping, so it drops the record, and the mapping stays
open, reported stuck, until the node reboots.

## Verity mappings carry the root hash in their UUID

From this release volumed creates each verity mapping with `dmsetup` and the
UUID `C8S-VERITY-<root hash>-<pod UID>-<volume name>`, where an earlier volumed
left veritysetup's `CRYPT-VERITY-` UUID ([volumes.md](volumes.md#opening-a-volume)).
A node of this release reports both as `verified`; an older node reports a
mapping with the new UUID as unknown storage and refuses a container mounting
an unencrypted volume through it. Roll the node image before volumed.
Encrypted volumes are not affected: their storage is reported from the crypt
mapping below.

## Shared volume stacks need this volumed to roll back from

`--share-immutable` names a volume's mappings for the volume, not for a pod
([volumes.md](volumes.md#sharing-one-stack-between-pods)). A volumed of an
earlier release does not recognize those names: it tries to close them as
strays, and those its pods still mount stay open, reported stuck, until the
node reboots. Stop the pods using shared volumes, or drop the flag and let
them restart, before rolling volumed back.

## The service-account volume needs a declaration

From this release, a node admits a container that receives its pod's
service-account volume only when the container's entry declares it with
`"serviceAccount": true` on a `deny` or `exact` mounts policy
([allowlist-entries.md](allowlist-entries.md#mounts)). The release's seed and
component set declare it for C8s's own components, and the router mounts its
token into `ta-attest` alone.

The seed, the component set and the TA configuration of this release carry the
member, which a release before the one that first reads it refuses wherever it
parses strictly. A worker on such a release powers off when it stages a
document whose TA configuration carries the member. So before the TA runs
this release's configuration, and before step 3:

1. Run the TA, every worker and every `c8s` CLI on a release that reads the
   `serviceAccount` member; a measured worker runs it once its VM is relaunched
   on that release's image. From a release that does not read it, upgrade to
   one that does first, as its own notes describe.
2. Add the member to each of your entries whose pods mount the volume under a
   `deny` or `exact` policy. A pod that does not use the Kubernetes API can
   instead set `automountServiceAccountToken: false` and mount no token of its
   own at that path. An entry with `any` mounts needs nothing. `c8s allowlist
   derive` takes the member only from `--mounts-file`. `c8s install
   --workload-ref` on this release writes it into an adopted entry whose pod
   template leaves automount on; that entry reaches a running TA only through a
   write you publish, as step 3 publishes the seed, not through install.

On a cluster of workers, this release's router must run before any worker is
relaunched on its image, which [step 3](#3-publish-the-ta-seed-and-the-component-set)
orders. The previous router pod mounts the token into every container, which a
worker on this image refuses. The new one mounts it into `ta-attest` alone,
which a worker on the reader release counts as a platform mount and admits.

`ta-attest` uses the token only to read pods for agent discovery, which
resolves pattern routes. A node that refuses `ta-attest` at start keeps the
whole router pod from serving (`CreateContainerError`). If `ta-attest` runs
without the token file, it exits at start; if the API refuses its token, every
pattern route answers 404 and the other routes serve.

A node enforces the declaration once it runs this release: a worker when it is
relaunched on the new image, a cloud node when step 5 upgrades its plugin.
Until then it admits the volume without one. A rollback to a release that
reads the member works one node at a time, and the rolled-back node again
admits the volume without a declaration. On a cluster of workers, keep this
release's router, and its component set in force, while you relaunch workers
on the earlier image. Apply the earlier router only once no worker it can run
on still runs this release's image, and while the earlier release's set is in
force: before its `--retire` deadline, or after `components unretire`
([step 3](#3-publish-the-ta-seed-and-the-component-set)).

Before rolling enforcing nodes, find the running containers that mount the
volume. The listing covers only pods that exist now; check the templates of
workloads with no running pod, such as one scaled to zero or a CronJob, too:

```sh
kubectl get pods -A -o json | jq -r '.items[] | . as $p
  | (.spec.initContainers // []) + .spec.containers | .[]
  | select(any(.volumeMounts[]?; .mountPath == "/var/run/secrets/kubernetes.io/serviceaccount"))
  | "\($p.metadata.namespace)/\($p.metadata.name) \(.name)"'
```

For each container whose entry has a `deny` or `exact` mounts policy without
the member, either set `automountServiceAccountToken: false` on a pod that does
not call the Kubernetes API, or add the member once the readers above allow it.
On a node that enforces the member, a container that lacks it is refused when
it starts: the pod stays in `CreateContainerError`, and `kubectl describe pod`
shows that the closest entry differs in `mounts`. Where the mounts a node
reports for a pod match no entry, the TA issues the pod's next certificate
without a workload name, so it gets no secret; a certificate issued before is
not revoked.

## Secret and volume readiness needs matching images

From this release, the operator webhook injects `--signal-ready` and a
`/secret-readyz` or `/volume-readyz` readiness probe onto each `c8s-secret` and
`c8s-volume` sidecar
([secrets.md](secrets.md#the-file-appears-after-your-container-starts),
[volumes.md](volumes.md#opening-a-volume)). Roll out the operator/webhook image,
the `get-cert` image (`get-secret` and `get-volume`), and the `armtls-mesh`
image together in the same component set. If the webhook rolls out ahead of
`armtls-mesh`, older mesh images answer `404` on `/secret-readyz` and
`/volume-readyz`, leaving pods permanently `NotReady`. If it rolls out ahead of
`get-cert`, older `get-cert` images reject `--signal-ready` at start.

## The pod CVM provider needs an https Cloud URL

From this release, the pod CVM provider refuses a `cloudURL` that is not an
`https` URL with a host and no user info, query or fragment, and it reaches
the Cloud API over TLS 1.3 only
([pod-cvm-provider.md](pod-cvm-provider.md)). An operator whose
`podCVMProvider` configuration names another `cloudURL` does not start, so its
webhooks and controllers stop with it, and a Cloud API that offers only TLS 1.2
fails every call. [Drain before changing the URL](#pod-cvm-instance-ownership), then before step 5 point `cloudURL` at the
Cloud API's `https` address, and set `cloudCAFile` if a private CA signs its
certificate.

## 1. Render the new release's TA seed

Render from the values the upgrade will apply, or the entries you publish are
not the ones its pods need — the same flags and `-f` file:

```sh
TA=https://<TA_ADDRESS>       # the TA this cluster trusts
helm pull oci://ghcr.io/confidential-dot-ai/charts/c8s-cloud \
  --version <X.Y.Z> \
  --untar
helm template c8s ./c8s-cloud \
  --namespace c8s-system \
  --kube-version 1.31.0 \
  -f ./c8s-cloud/values-<PLATFORM>.yaml \
  -f values.yaml \
  --set-string ta.address=<TA_ADDRESS> \
  --set-file ta.measurementsConfig=ta-pin.json \
  --set-file ta.operatorKeys=c8s-operator-pub.pem \
  --show-only templates/allowlist-seed.yaml |
  yq '.data["allowlist-seed.json"]' > seed.json
c8s allowlist lint seed.json
```

The lint prints `ok: no findings`. `<PLATFORM>` (`aks-snp`, `aks-tdx`,
`gke-snp`) is the chart stock file this cluster installs with, and `<X.Y.Z>`
the version without its leading `v`. The chart carries the release's image
digests. Add `--set volumed.enabled=true` if you install with `--volumes`.

## 2. Note what each node's admission plugin enforces

```sh
curl --unix-socket /run/nri-image-policy/health.sock http://localhost/healthz
```

```text
{"status":"ok","allowlist_version":41}
```

Run it on every node and keep the highest number; `not ready` and `0` both mean
no TA document has been applied there yet, so count that node as 0. Without a
node shell, `kubectl -n c8s-system logs -l app=c8s-nri-image-policy -c install
--tail=2` prints that body and the `[http 200]` line after it, from the
installer's last run on each node; the plugin keeps pulling, so that number
can be below the version the node enforces now.

## 3. Publish the TA seed and the component set

```sh
c8s allowlist apply seed.json \
  --url "$TA" \
  --image-policy-file ta-pin.json \
  --operator-key c8s-operator.key
```

Every entry gets a diff line — `+ <name> (new)`, `~ <name>`, or
`= <name> (unchanged)` — and then an `applied <name>` line; one write replaces
the whole live entry of every name. A lint error prints on stderr and nothing is
written.

A cluster of measured workers admits c8s's own components — the injected
sidecars, the router and volumed — from the component sets in force, not from a
worker image's base allowlist, so publish the new release's set too, naming what
happens to the previous release's set:

```sh
c8s allowlist components add component-set-<TEE>.json \
  --url "$TA" \
  --image-policy-file ta-pin.json \
  --operator-key c8s-operator.key \
  --retire <PREVIOUS>=<DEADLINE>
```

`component-set-<TEE>.json` is the new release's asset for the CPU TEE the
workers boot, `<TEE>` being `tdx` or `sev-snp`; download and verify it as
[releases.md](releases.md#verify-an-allowlist-seed-and-component-set) shows.
`<PREVIOUS>` is the version of the previous release's set, as `c8s allowlist
components list --url "$TA" --image-policy-file ta-pin.json` prints it; where
it prints no set, leave out `--retire`. `<DEADLINE>` is an RFC 3339 UTC time
that lies ahead, such as `2026-12-01T00:00:00Z`.
`--remove <PREVIOUS>` ends the previous set with this write instead of at a
deadline ([allowlist-and-capabilities.md](allowlist-and-capabilities.md#component-sets)).

Once the deadline passes, each worker ends every pod that only the previous set
admits
([allowlist-and-capabilities.md](allowlist-and-capabilities.md#refresh-and-anti-rollback)).
So on a cluster of workers, keep this order:

1. Run both writes of this step: the seed `apply`, then `components add`. A
   worker on the new image admits the components this release changed only
   from the new set.
2. Apply this release's router while every worker still runs the previous
   image: render `cluster.yaml` with this release's
   `c8s worker control-plane render`
   ([launch-configuration.md](launch-configuration.md#a-workers-control-plane)),
   apply it, and wait until the router pod is Ready, with
   `kubectl -n c8s-router wait --for=condition=Ready pod --all --timeout=5m`.
   In `acme` mode, omit `--router-rolling-update` where one of the two releases
   is from before router pods answered each other's ACME challenges, also when
   you roll back
   ([why](launch-configuration.md#a-workers-control-plane)).
   `--router-node-ports` can stay: its ACME Service sends validation to the new
   pod. Go from one router to several only after this upgrade
   ([how](launch-configuration.md#several-routers)).
   A worker on the new image refuses the previous router pod, which stays in
   `CreateContainerError` there
   ([why](#the-service-account-volume-needs-a-declaration)).
3. Relaunch each worker on the new release's image.
4. Let the deadline pass only after the last relaunch, and after the last time
   you might roll back to the previous release.

To roll back after the deadline, first put the previous set, which the document
still holds, back in force with `c8s allowlist components unretire <PREVIOUS>`,
under the same `--url`, `--image-policy-file` and `--operator-key` flags, then
relaunch the workers on the previous image.

A new cluster takes its first set the same way, without `--retire`, before its
first pod ([launch-configuration.md](launch-configuration.md#a-workers-control-plane)).

## 4. Check the TA's version, and raise it if a node is ahead

```sh
c8s allowlist list \
  --url "$TA" \
  --image-policy-file ta-pin.json
```

```text
version 48: 9 workload(s)
```

A table of the entries follows. A node applies a pulled document only when its
version is above the one it applied already, so this number must beat every
number from step 2. The counter rises by one per write, whatever the number of
entries, so the `apply` in step 3 raises it by one; an `apply` that changes
nothing raises it too.

A version at or below a node's means the TA restarted since that node last pulled,
so its counter started from the seed again. Repeat step 3 until `list` passes
the highest number from step 2. A node that stays higher takes nothing until its
plugin restarts: restart containerd there, one node at a time, having published
every entry its pods need, since on that first pull the plugin kills what the
new document does not admit. A pod that keeps running through the restart gets
no secret and no mesh certificate renewal until it is recreated, so delete those
pods afterwards. A measured worker has no shell for that, so
relaunch its VM instead; it stages the new policy at boot. Repeat step 2 until
every node reports a version at or above this one.

## 5. Run the upgrade

Run the `c8s install` command you installed with, from the new release's CLI. It
runs `helm upgrade --install` and, with `--wait` on by default, returns once the
release is ready; confirm the router namespace too, with
`kubectl -n c8s-router wait --for=condition=Ready pod --all --timeout=5m`.

`c8s install` runs one router. An upgrade that changes its pod rolls it, and the
front door is down from the moment the old pod stops serving until the new one
serves — up to 10 seconds for the old pod to go, since it holds the public port
of its node, plus a few seconds for the new pod to start. In `acme` mode the new
pod also orders a certificate first, once it has fetched the routes or, if the
TA does not answer, after a minute. Several routers, which
`c8s worker control-plane render --router-replicas` runs, roll one at a time
while the others serve
([launch-configuration.md](launch-configuration.md#several-routers)).

Where the upgrade changes the node's admission plugin too, the front door can
stay down for about 55 seconds. Helm applies the new router and the new plugin
at once, so the first replacement pod can start on a node still running the
previous plugin and carry the packet rules that plugin installed; the new plugin
refuses that pod and deletes it, and the router's Deployment starts another one.
The front door serves again once that pod is ready.

Install reads the allowlist the TA serves and refuses when an entry step 3
publishes is not there; it warns and goes on where it cannot reach the TA. It also
refuses when the resolved policy would deny a platform pod the cluster already
runs, before touching anything; `--force` overrides that one. The previous
release's entries stay in the allowlist, so a rollback still matches them.

A release upgrade restarts every confidential workload pod. A node's plugin
admits only the sidecar images its own configuration names, so it deletes a pod
whose injected sidecars are the previous release's; the workload's controller
recreates it with the new ones, and a pod no controller owns does not come back.
Pods go as the new plugin takes each node, one node at a time, and a deleted pod
is serving again about 40 seconds later.
