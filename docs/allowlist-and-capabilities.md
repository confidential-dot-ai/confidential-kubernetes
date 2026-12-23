# Allowlist and capabilities

Under the fail-closed image policy, a container starts on a C8s node only where
an allowlist entry names its image digest and the launch that digest is given.

Guarantee:
[Only allowlisted code runs](guarantees.md#only-allowlisted-code-runs),
[No privileged way in](guarantees.md#no-privileged-way-in).

The allowlist is the operator's policy of workload entries: named container
sets, each binding an image digest to the command line, environment, and mounts
that image may run with. Every field:
[allowlist-entries.md](allowlist-entries.md).

The image reference a pod presents is chosen by the untrusted host and is not
bound to the image that runs. The digest is. So no admission decision reads the
reference, the entry name, or the container name; every one of them keys on the
digest. The entry name is load-bearing elsewhere: it is stamped on a matching
pod's certificate and is the `confidential.ai/cw` annotation's value.

A pod admitted by the served allowlist must name its image by digest
(`name@sha256:...`): a tag is resolved when the node checks it, not bound to the
image the runtime starts, so a tag reference is refused with `image must be
referenced by digest`. Only the base allowlist keeps tags, for the images the
node image carries, and so do pods in mesh-exempt platform namespaces, which
never receive workload traffic. A worker keeps no tags: its registry is its
control plane's.

## The model

One entry declares init and main containers. Each container pins a digest with
its `command`, `args`, `env`, and `mounts` policy; the entry as a whole carries
a secret grant and its `egress` entries. An absent `command`, `args`, or
`mounts` policy means deny, and a digest no entry names never runs.

A digest may run several ways, because admission at the per-container gate is
the union across entries: a base image two workloads share is admitted for a
container of either pod if either entry admits that launch. A shared image is
legitimately invoked differently, but one entry widening a shared digest widens
it everywhere, which `c8s allowlist lint` reports.

Decisions about a whole pod instead need exactly one entry to match, which it
does only when every container running in the pod is one it declares and every
main container it declares is running. Secret release, the matched-workload
stamp — the entry name written into the pod's certificate — and the `egress`
entries rest on that match, so two entries no running set can tell apart are a
lint error.

## Where and when it is checked

Two independent points enforce, at different strengths. The node's admission
plugin (`nri-image-policy`) runs in the node CVM, below the API server, and
sees every container three times:

| Point | What it reads | What it checks |
|---|---|---|
| Container creation | the digest and the effective argv | `command` and `args` |
| Adjustment validation | the same, plus environment and classified mounts, after every plugin's edits | the whole launch policy |
| Container start | the OCI spec containerd persisted | that policy again, then host privilege |

Validation is the hook whose refusal always rejects creation, and the node image
registers the plugin as a required validator of the container runtime, so the
runtime creates no container while the plugin is disconnected. The runtime
skips the start check while the plugin is disconnected, and, if it predates the
NRI failure policy, when the plugin does not answer in time. On the measured
node image, the runtime refuses a start the plugin does not answer in time,
and `c8s-runc` refuses a start whose check was skipped
([node-exec-mode.md](node-exec-mode.md#start-records)). Installed enforcement
has no such wrapper, so there a skipped start runs on the create-time verdict
until the plugin stops the container: at once after a timeout, and at its next
synchronization for a start sent while it was disconnected.
Before the first
pull lands only the base allowlist admits — the entries the plugin carries in
its own boot config ([Bootstrap](#bootstrap)); `nriImagePolicy.policy.mode:
audit` admits anyway and logs denials.

In a pod CVM the plugin also verifies the selected image against containerd's
content and unpacked rootfs before measuring it ([Pod image
binding](#pod-image-binding)), and the runtime wrapper starts the created
process only with a one-use permission from the live plugin
([node-exec-mode.md](node-exec-mode.md#pod-admission-before-start)).

The Trust Authority (TA) — the VM outside the cluster that
serves this policy and signs each pod's certificate — checks again when it
issues a pod's certificate: it asks that pod's own admission inventory which
images the sandbox runs and requires every reported digest to be allowlisted,
against one atomic snapshot ([armtls.md](armtls.md#sandbox-identity)). That is
membership, not the whole entry, because issuance lands mid-lifecycle, where the
running set is a subset of what the pod declares; when the set does match
exactly one entry, the TA stamps the leaf with its name
([armtls.md](armtls.md#matched-workload)). Neither point gates a combination of
images, since the plugin sees one container at a time: secret release is where a
whole entry is required ([secrets.md](secrets.md)).

## What a launch policy constrains

A process policy constrains what a pod may run instead of the image's baked
`ENTRYPOINT` and `CMD`, because an image with an overridable entrypoint can
otherwise run any command under an allowlisted digest.

An environment policy covers the complete launch environment, image defaults
and runtime additions included. Pin it whole:

```json
"env": {"policy": "exact", "values": {"PATH": "/usr/bin:/bin", "MODEL_DIR": "/models"}}
```

Or list exactly the variables the container launches with, each pinned or only
required to be present:

```json
"env": {"policy": "match", "variables": {"MODE": {"exact": "production"}, "GPU_SERIAL": {"present": true}}}
```

A `match` policy rests on per-variable evidence, which a node records only for a
digest its applied policy lists; missing evidence fails closed. To start using
`match`:

1. Upgrade every allowlist consumer to one release, then publish the policies
   ([upgrade.md](upgrade.md)).
2. Wait until every affected node logs `pull loop: allowlist refreshed` — or
   `initial allowlist pulled from the Trust Authority`, if it started after you published — at a
   version at or above the one `c8s allowlist list` reports.
3. Recreate the affected pods; a restarted container keeps the sandbox's earlier
   records, which the match must admit too.

Mounts are classified by what the node can prove about the source, not by the
destination alone: a `hostPath`, an `emptyDir`, and a ConfigMap can arrive at
the same path with very different authority. The classes are `platform` (the
node's own, admitted without a rule), `emptyDir`, `data`, `host`,
`nodeRootFile`, a read-only file the node proves came from the measured
dm-verity root, and `fsVerityFile`, a read-only file whose kernel fs-verity
digest the node measures through the container's root at its start check. The destination still participates: a platform mount is
recognized by destination and source together, and a `data` rule only under
`/mnt/c8s-data/`, where operator-supplied content must sit, on storage the node
proves memory-backed or encrypted — which no persistent volume is
([operator.md](operator.md)) — or verified, the read-only dm-verity mapping of
an unencrypted volume ([volumes.md](volumes.md#the-mount-policy)).

The kubelet stages every pod volume under the pod's own directory, including a
`hostPath` mounted with `subPath` and a `local` persistent volume, so a source's
path does not prove the pod owns it. A volume directory is `emptyDir` for an
`emptyDir` volume, `data` for a C8s volume's placeholder and for a ConfigMap,
Secret, projected, downward API or CSI volume. A `subPath` mount is `data` only
when its backing mount, read from the node's mountinfo, lies inside one of those
volumes of the pod. Every other staged volume, such as a `local` or NFS
persistent volume, is `host`, and so is a `subPath` whose backing the node
cannot read.

## Host privilege

The allowlist bounds which images run. It says nothing about what a container
is handed, and on a node CVM that is the whole difference between a tenant
container and node root: `privileged: true`, `hostNetwork`, a `hostPath` of
`/`, or a device node hands an allowlisted image the node's memory, the volume
plaintext, and the admission plugin itself.

So the measured node image's plugin applies a second, fixed policy to every
container at start. A container is denied when it holds a host ipc, network,
pid, or uts namespace; a bind mount whose source the pod does not own, which
includes a staged volume classified `host`; a device
node, a CDI device, or a host network device; an OCI hook; a container sysctl;
or the marks of a privileged container, which are no cgroup namespace or a
writable `sysfs` or `cgroupfs`. Privilege is inferred, not read: the runtime
view carries no privileged flag, `no_new_privs`, masked paths, or AppArmor
profile, and an unobservable namespace reads as a violation, so a pod or
container spec the plugin cannot see is denied rather than assumed safe. The
kubelet event names the violated rules; the whole observation stays in the
node's own log.

A host bind is set aside when an allowlist declaration hands it to that launch:
one that pins the launch (command, args and mounts not `any`, the environment
constrained), admits that launch whole, and names the bind in its `exact` mount
policy — a `host` rule by source and access mode, a `nodeRootFile` rule also by
node-root provenance, an `fsVerityFile` rule also by the fs-verity digest the
start check measures. The base and a served document both grant, and one
declaration has to grant the bind on its own; `mounts: any` grants nothing.
Only that bind is set aside: every other violation still denies the container,
and a writable `host` rule grants write access to the node path it names.

A pod's host ports are the one host privilege the exemption below never
excuses: the node's own pods take the node's network, so a published port is
the pod's own doing. NRI carries no port mapping, so the plugin reads the
mappings containerd recorded for the sandbox, checked against the pod's name,
namespace and UID. Unless an entry declares every one of them, the sandbox is
refused before a container of it exists and containerd takes the port mappings
down with it. A container of such a pod then runs only under an entry that
declares those mappings and admits its launch; the mesh and credential clients
the node injects into a member pod are not held to it, as no entry declares
them. A record the plugin cannot read, one that puts the sandbox on the node's
network where NRI shows its own, and a mapping bound to a single node address
each refuse the pod; a sandbox containerd no longer has decides nothing about a
container already running. A pod on the node's network maps no host port of its
own: the kubelet records its container ports as host ports there, which name
the node's.

A container's capabilities are read, not inferred: the runtime view carries
none, so the plugin reads the OCI spec containerd stored for the container.
Every capability in the spec's five sets — bounding, effective, permitted,
inheritable and ambient — has to be in the node's default set (the container
runtime's default less `NET_RAW`, `SETUID` and `SETGID`) or declared by the
entry that admits the whole launch. A container on a platform role holds none,
whatever an entry declares. A spec the plugin cannot read, one describing no
process, and one naming no capability sets each refuse the container, whatever
the sandbox policy mode; a container containerd no longer has decides nothing
about one already running. A pod in a namespace the measured mesh policy
exempts keeps the capabilities the runtime gave it, as it does under the
runtime wrapper's floor
([node-exec-mode.md](node-exec-mode.md#the-privilege-floor)), and so does a
worker's static pod whose launch a base entry pins.

The measured runtime wrapper holds the same containers to the same bound at
the create, for the containers its floor covers and whatever the plugin's
state: beyond the node's default set, a container holds only the capabilities
the plugin recorded for its launch at the check whose failure fails the create
([node-exec-mode.md](node-exec-mode.md#the-privilege-floor)).

The chart renders this policy off on every lane it installs
(`policy.sandbox: "off"` in the plugin configuration it writes), because the
exemption below rests on a measured base and a chart-rendered base is the
cluster admin's to choose. What
remains there is control-plane admission the operator owns: the chart's
`<release>-deny-host-namespaces` policy, refusing host namespaces, host ports,
and `hostPath` volumes to pods outside the release, router, `kube-system` and
`local-path-storage` namespaces, the set every cloud install exempts
([operator.md](operator.md)).

Some containers must hold host privilege: the worker's static pods, and node
services — pods of one container serving the whole node, which a component
set's `nodeService` entry names (below). The static pods are the node's trusted
computing base (TCB), and their exemption belongs to whoever measured them.
C8s's other node-side programs, such as the enforcer, run on a worker as
systemd units outside any pod, so this policy never sees them. Only a boot
config can mark its own base allowlist as the node TCB. The measured
node image sets that marker, since its base is measured with the image; a
chart-rendered base must not, and no served document can claim it: the marker is
a boot-config key, not an allowlist field.

A worker ([launch-configuration.md](launch-configuration.md)) answers to a
control plane outside its TEE. That control plane picks the image a pod runs,
writes every API pod's spec, and can read the values in the static pods'
launches, so a worker's measured config (`worker: true`) exempts one case and
nothing more: a kubelet static pod (sandbox annotation
`kubernetes.io/config.source: file`, which the kubelet sets itself and writes
`api` for every API pod) under an entry that pins its launch — command, args
and mounts not `any`, and the environment constrained. Its manifest comes from
the worker's own staging, out of the measured image and the document the launch
bound.

No other static pod is exempt. A pod the control plane writes (an API pod)
holds the host binds, host ports and capabilities an entry declares for its
launch, as the router does, and no other host privilege, unless it is a node
service. A static pod's entry, which the worker's floor marks
`staticPod: true`, grants no host bind, host port or capability, and a boot
config whose static-pod entry declares host ports or capabilities is refused.

A component set in force grants one more exemption: the container of a node
service, such as `volumed`, is excused the host-privilege rules a static pod the
measured base pins is excused. It holds the host namespaces, devices,
capabilities and privileged marks its pod asks for. A pod CVM admits no node
service. The entry pins the launch's digest, command, args, environment and
mounts, and nothing else in the pod spec; the runtime wrapper's floor keeps the
working directory off data and host mounts. So whoever holds the operator key
can run code as root on a worker; that is the cost of fixing a node service
without a relaunch. Host ports are no part of the exemption: they are declared
or refused as for every other pod. The mesh protects a node service like an API
pod when it runs in its own network namespace; one whose pod asks for the host
network is not a mesh member, as a static pod is not.

The enforcer grants the exemption only while the container is the only one its
pod has started and no other pod on the node has started a node service; a
launch the entry admits in any other pod is refused, naming the rule. The rules
and how they follow the sets in force are in
[allowlist-entries.md](allowlist-entries.md#component-sets). Where each part is
enforced:

| What | Enforced by | When |
|---|---|---|
| The entry's shape: one container, its launch pinned | the Trust Authority, and each node | the Trust Authority refuses a write that breaks it; a node ignores a served set that breaks it |
| The pinned launch and the pod rules | the enforcer | at the container's [adjustment validation and start](#where-and-when-it-is-checked), and at each [recheck of running containers](#refresh-and-anti-rollback) |
| The grant | the runtime wrapper's floor | at the container's create, from the record the enforcer wrote |

A recheck stops a container the rules no longer admit only under
`policy.mode: fail-closed` with `policy.enforce_existing` set, as on a worker,
and outside the exempt namespaces, which a worker has none of.

The enforcer records each grant under `/run/nri-image-policy-node-services`,
removed with the container. The runtime wrapper's floor trusts that record and
judges neither the launch nor the pod rules
([node-exec-mode.md](node-exec-mode.md#the-privilege-floor)). The Trust
Authority judges neither.

The pod rules read the containers the enforcer has recorded for each sandbox.
Where it has not recorded them yet or cannot read them, it refuses rather than
guess:

- A starting enforcer refuses a node service's container create until it has
  recorded the containers that ran before it started; the kubelet retries the
  create.
- While a node service is declared, a pod whose records the enforcer cannot
  read, because one of its containers ran with no resolved image digest, starts
  no container, and while it lives no node service starts on the node. The
  refusal names that pod's sandbox, the enforcer logs the image whose digest it
  could not resolve, and deleting the pod lets node services start again.
- An enforcer whose config sets no `workload_claims.socket_dir` keeps no
  records, and refuses every node service.

The pod rules, and the refusals above, refuse only under `policy.mode:
fail-closed` with `policy.sandbox: enforce`, as on a worker. With
`policy.sandbox: off` the enforcer neither refuses nor logs; with
`policy.sandbox: audit` or `policy.mode: audit` it logs the refusal and admits
the container. An admitted container the rules refuse is not a node service: it
gets no grant, so the runtime wrapper's floor still holds it.

A worker's config also names no mesh-exempt namespace, so the mesh protects
every API pod with its own network namespace wherever the control plane puts
it; a static pod is the node's own and is never a member, on any node. It names
no credential attestation port: its credential clients verify through the
node's attestation socket.

An open entry admits its image, and the pod is sandboxed like any other, the
host network included.

GPU devices are set aside outside the node TCB too. containerd applies the
edits of the CDI devices a container requests (the CRI `CDIDevices` field or a
`cdi.k8s.io/` annotation) before the plugin sees the spec, so they arrive as
plain device nodes, hooks, and bind mounts. For devices of the kinds
`k8s.device-plugin.nvidia.com/gpu` (the NVIDIA device plugin's spec) and
`nvidia.com/gpu` (the node's `nvidia-ctk cdi generate` spec), the plugin
re-expands the requested devices from the spec files in `/etc/cdi` and
`/var/run/cdi`, which only node code writes, and sets aside exactly the device
nodes, hooks (stage, path, args, and env), and bind mounts (source, destination,
and read-only flag) that expansion produces. Any other device node or hook, a
device of another kind, and a device that no spec or two specs define stay
violations, and so does a spec that changed between containerd's read and the
plugin's. The container still needs an allowlist entry, and the CDI bind mounts
still have to match that entry's mount policy. An entry pinning the launch the
injection leaves — the variables the spec sets, the binds it adds — declares
capabilities for it like any other entry, recorded at the create for the
runtime wrapper's floor
([node-exec-mode.md](node-exec-mode.md#the-privilege-floor)). A device an NRI
adjustment asks for instead is resolved by the runtime after the plugin has
answered, so its device nodes, hooks and binds reach the container with nothing
to attribute them to, and the container is refused.

A measured base, or a component set the node holds in force, can also tag a
container with a platform role, the identity C8s's own node-side invocations
run under. It grants the role only with the argv and the exact mount table that
invocation is given, so a pod's own container running the same invocation with
mounts of its choosing holds no role ([secrets.md](secrets.md)). When the base
and a set in force bind one launch to different roles, it holds none. What this
policy cannot see, the runtime wrapper reads from the container's bundle
([node-exec-mode.md](node-exec-mode.md)).
A base entry may also list `execs`, the exact commands the wrapper lets
through into a running container of its bytes, YAML-only for the same reason
([node-exec-mode.md](node-exec-mode.md#granted-execs)).

## Writing policy

Reads are unauthenticated: consumers fetch `GET /allowlist` over armTLS —
mutual TLS whose certificates carry TEE evidence — pinned to the TA's launch
measurement, and that attested channel is the document's integrity in transit.
The router publishes the same reads to anyone
([operator.md](operator.md#unauthenticated-reads)). Each entry's launch
specification and grant paths are public on purpose, so that a client can
verify them; neither may hold a secret value.
Writes are authorized by an operator EC key whose public half the TA pins: the CLI
mints a short-lived token bound to the exact method, path, and body, so a
captured token cannot be replayed against another method, path, or body, and
each token authorizes one request, so it cannot be replayed at all (the TA answers
a replay with 409).

`PUT /allowlist` is the one write: it carries the whole document, and the token
that authorized it is that document's signature ([below](#allowlist-history)).
It takes `If-Match: "N"`, the strong tag of version N, the version that
`GET /allowlist` serves in `X-C8s-Allowlist-Version`: the TA replaces the document
only while the version is still N and answers 412 otherwise, leaving the
allowlist unchanged.
A write without `If-Match` replaces the document unconditionally.

`c8s allowlist add`, `apply`, `edit` and `delete` read the live document, make
their change to it, and write it back under the version they read; on a 412
they re-read, print what the other write changed, and make the change to the
newer document, for a bounded number of attempts. `upload` instead fails,
since its file is the whole document: run it again to see the new diff.
Against a Trust Authority replica set the write is also conditional on the
document that was read, and is refused the same way when the live one
differs: after `c8s ta ha resolve` the kept allowlist can have the version the
dropped one had.

## Component sets

The components section of the document lists the component sets the cluster
admits: one release's entries for the containers c8s itself runs, the injected
sidecars, the router and the node services
([allowlist-entries.md](allowlist-entries.md#component-sets)). A set without a
deadline is current; a set with a deadline is retiring and in force until that
deadline.

A release publishes its set as a **set file**: an allowlist document holding
that one set and nothing else, one per CPU TEE
(`component-set-{tdx,sev-snp}.json`, [releases.md](releases.md)), since the
router's entry pins the CPU TEE it attests on. A cluster needs one such write
before its first pod: a worker image admits its own components from the set in
force, not from its measured base. The set must pin the digests the worker
image was built with, so take it from the release that built the image. For an
image built from a commit without a release, the `c8s node-image render` run in
[Bootstrap](#bootstrap) also writes the set as `component-set.json`: the
document a release publishes as `component-set-<TEE>.json` for the TEE the
render's `--hardware-platform` names, and `components add` takes it the same way. It
carries the CLI's own version; a CLI whose version is not a release tag
(`vMAJOR.MINOR.PATCH`, optionally with a pre-release) writes none and prints
why. `c8s allowlist components add FILE` puts the
set in as a current set and says what happens to the sets already there:

```
# add the new set and leave the old one in force
c8s allowlist components add component-set-sev-snp.json

# add the new set and give the old one a deadline
c8s allowlist components add component-set-sev-snp.json \
    --retire 0.42.1=2026-12-01T00:00:00Z

# add the new set and end the old one now
c8s allowlist components add component-set-sev-snp.json \
    --remove 0.42.1
```

`--retire` and `--remove` repeat, and name sets the live document holds. A
deadline is RFC 3339 UTC with second precision and lies ahead. `retire
VERSION DEADLINE` sets or moves one deadline, `unretire VERSION` takes it off,
and `remove VERSION` removes one set; each is one write of its own.

A removed set leaves the document only when no workload entry lists one of
its images and no other set in force lists an image it binds a role to. Until
then it stays, ended at the time of the removal: such an entry would admit the
set's containers without their roles, and the ended set still declares them,
so each node and the Trust Authority refuse them as they refuse any ended
set's. The command names the entries; delete the workload entries with `c8s
allowlist delete`, then remove the set again to drop it. A release's TA seed
lists its component images as workload entries, so a set removed after an
upgrade stays until the previous release's entries are deleted. `unretire`
puts a set that stays back in force.

`components list` prints every set of the live document in version order: its
version, whether it is current, retiring until its deadline or ended at a
deadline past, how many entries it holds, and the digest of those entries.

Each of these commands writes the whole document conditionally, as `apply`
does, and prints the sets the write left. A set file carrying a deadline,
workload entries or a second set is refused. `retire` and `remove` refuse a
result with no current set, which would leave new pods without their c8s
components, unless `--force`.

## Refresh and anti-rollback

Every node polls `GET /allowlist` every 5s, the `allowlist.pull.interval` the
chart and the measured node image both fix, and refreshes when the document
changes: the TA tags it with its digest,
`"sha256:<hex>"`, and sends its version in `X-C8s-Allowlist-Version`, and the
response carries `Cache-Control: no-store`. The document swaps wholesale, gated
by that monotone version: a consumer applies a pull only if its version is not
below the last applied, and a 304 raises the last applied version to the one
it names.

Every reply, including a 304, carries `X-C8s-Certificate-Lifetime`, the seconds
of the longest leaf the Trust Authority issues (`--cert-ttl`, capped at 24h), so
a poller knows how long a certificate issued under a document it has not yet
seen can live.

Nodes ask for the allowlist in effect (`?requester=node`). The node plugin
sends it over attested TLS to the TA; anything else sending it just gets the
allowlist in effect. An allowlist write takes effect on nodes
`--allowlist-node-delay` (90s) after the TA adopted it. The TA issues
certificates under it at once, and router certificates (`--router-cert-ttl`,
1 min) last less than that, so any router still serving advertises it before
it takes effect. A write replaced before it takes effect never does. The delay
runs on the TA's monotonic clock from when this process wrote the entry, or
from when it started for an entry it found in its history, so a wall-clock
step changes nothing; the `published_at` the history records plays no part.
After a restart nodes therefore get no allowlist for a full delay; on a fresh
store the first allowlist takes effect at once. A TA process never hands
nodes an older allowlist than one it already handed them. Requests in flight or queued when a write takes
effect can still reach the new code, and removals wait the delay too. A node image older than this change enforces a
write at once.

This matters because policy can tighten: narrow `args`, revoke a grant, remove
an entry. A merge would let a host that withholds an update keep the laxer
policy live forever; version-gated replacement fails toward the last applied
policy instead — stale, never open. The high-water mark is process-local, so
rollback is rejected only within a plugin's lifetime.

Applying is not only about what starts next. Under `nriImagePolicy.policy.mode:
fail-closed`, the chart's default, every node also rechecks its running
containers — at startup and after each document it applies — and kills those
the document no longer admits, outside the exempt namespaces. Enforcing the
running set is not a switch: every C8s lane does it. Those are namespaces a boot config lists as holding platform pods
the allowlist does not describe, admitted against the image repositories the
same boot config carries for them (Corner 8 of
[getcert-workload-binding.md](getcert-workload-binding.md)). So removing or
narrowing an entry stops its containers on every node within
`--allowlist-node-delay` plus one refresh interval.

A node judges a component set's deadline by the Trust Authority's time: every
poll reply, a 304 included, carries the `Date` the node reads it from, and that
time never goes backwards. On each poll a node whose deadline has passed rebuilds its
index from the document it already holds — the set ends within one refresh
interval of its deadline, under the same bytes at the same version — and
rechecks its running containers as an applied document does.

A pod is on the component sets that admit every C8s component container it has
run — the containers a role is bound to. A node computes that from the
containers it has recorded for the sandbox, each judged at the Trust Authority's
time, so a restart recovers the membership with the containers. The one
exception is a set a write removed while the node's enforcer was down: after
the restart its containers hold no role. So a pod that was running before the
restart is off its sets when no entry in force admits one of its containers.
That check takes an `fsVerityFile` bind recorded with no measured digest on its
source alone; the check of each running container judges the digest.
This holds for the rest of the sandbox's life: a later write that revokes one
container of such a pod ends the whole pod, where the recheck of any other pod
stops that container alone. One set must admit them all: a component
container the pod's sets do not admit is refused, and the refusal names the
sets, so a pod cannot mix two releases' components. A pod whose component
containers the measured base alone admits is on no set, and is judged as a pod
without them.

Once no set a pod is on is in force — its deadline has passed, or a write
removed it — the node refuses the pod every further start, the tenant's own
containers included, and ends the whole pod: it stops every container of it and
asks the API server to delete the Pod, so its controller replaces it on a set
in force. A main container left without its sidecars would be cut off from the
mesh and would still hold its secrets, and a dropped delete would otherwise
leave the kubelet starting it again. A pod a newer set also admits runs on when
the older set ends. The Trust Authority refuses a certificate and a secret to a
pod with a container whose launch only ended sets declare
([armtls.md](armtls.md#sandbox-identity)). Under `policy.mode: audit` a node
logs a start the component sets refuse and admits it, and does not end a pod
off its sets; a worker runs fail-closed.

A node must also keep up with the Trust Authority. A poll is **fresh** when its reply, a
304 included, names by ETag the document the node applies, so a document the
node refuses, and 304s for it after, leave the node behind. The **freshness
limit** is the certificate lifetime the reply reports, at most 24h, and 24h
when the reply reports none. It is counted on the node's own clock.

Past the limit without a fresh poll the node starts no further container of a
pod the served document admits — a new pod and a restart of a running pod's
container alike — until a poll is fresh again. What already runs keeps running
until its certificates run out, and the node keeps the served document in
force, so the poll that lands measures nothing again. The pods the base
allowlist admits, a node's static pods, are unaffected. So a host gains nothing
by cutting a node off, holding a write back, or feeding a node a document it
refuses. The cost is that a node unanswered for longer than one certificate
lifetime takes no new pod, tenant pods included, until the Trust Authority
answers it again.

A node is not fresh until its first poll of this process lands. The startup
fetch gives up after five failed attempts, at least 30s in all. The node then
holds its base allowlist alone: the startup recheck stops each container it
recovered that the base does not admit, ends no pod, and the node refuses new
containers the same way until a poll lands. The first document to land then
ends the recovered pods off their component sets. A node that
follows a replica set's chain stops nothing at that recheck until an allowlist
has landed. A restart while the Trust
Authority answers stops only what the document does not admit and the pods off
their component sets. `GET /healthz` reports `fresh` and `freshness_limit_seconds`, so an
operator sees a node falling behind before it stops taking pods.

## Bootstrap

Two documents start the platform before the TA serves anything. The base allowlist
is the set of entries each plugin holds in its own boot config, checked ahead of
every pulled snapshot and never changed by a pull, so a node admits the platform
before the TA is reachable and a failed pull never drops it. The chart renders it
from `nriImagePolicy.bootstrapAllowlist`; a measured worker image carries the
entries of its own static pods, and nothing else, in
the floor its own build rendered, which it bakes at
`/usr/lib/c8s/image-policy.yaml` and staging fills in and writes to
`/etc/nri/conf.d/image-policy.yaml`, where the plugin reads it
([launch-configuration.md](launch-configuration.md#staging-a-worker-document)).

The TA seed is the component entries this release needs served. The chart
renders them into a ConfigMap from the resolved component digests, its
argv-pinned platform entries, and
`nriImagePolicy.bootstrapAllowlist.workloads`;
`c8s install --allowlist-seed-out` writes the same document for
`c8s ta config new`, which merges it with the operator's tenant workloads
into the configuration the TA VM boots on. The seed holds entries only: one
whose `components` section holds a component set is refused, since an
operator writes component sets and a TA seeds none. The seed is a render of this
release under the flags the install was given, so it must be written with the
flags the final install runs with, except `--ta-address` and `--ta-pin`,
which identify the TA once the seed has been generated. `--chart`, `--platform`, `-f`,
`--operator-keys`, `--volumes`, `--workload-ref`, `--namespace` and
`--release` all change the entries; an install whose flags differ from the
seed's finds the TA serving another shape and refuses. Each component entry's name
carries its image and the digests of its policy, so an image bump or a
configuration change adds an entry beside the old one. Seeding runs once, at
start: it adds every name the store lacks and retires the chart-generated
shapes its seed replaces, leaving an operator entry under any other name
untouched, so an operator edit survives until the TA VM restarts and a
deleted entry returns then for as long as the configuration carries it.

A cluster of workers runs no chart install, so it has no `--allowlist-seed-out` to
take the seed from. The worker image's release publishes the seed instead, as
`allowlist-seed-tdx.json` and `allowlist-seed-sev-snp.json`, listed by SHA-256
in its signed statement
([releases.md](releases.md#verify-an-allowlist-seed-and-component-set)):

```sh
c8s ta config new --allowlist-seed allowlist-seed-sev-snp.json ...
```

For a worker image built from a commit without a release, `c8s node-image
render` of that commit writes the same document, given the digests the image
was built with:

```sh
c8s node-image render \
    --output-dir seed \
    --hardware-platform sev-snp \
    --kube-version v1.36.7 \
    --image-digest sha256:<operator/get-cert digest> \
    --armtls-mesh-image-digest sha256:<armTLS mesh digest> \
    --volumed-image-digest sha256:<volumed digest>
c8s ta config new --allowlist-seed seed/allowlist-seed.json ...
```

The seed must be the release the worker image was built from: a seed from
another release leaves pods waiting in `c8s-cert-wait`.

## Allowlist history

The TA keeps an append-only history of every document it served: a write that
changes the document appends an entry, as does the TA's start when the document
differs from the head. A policy digest is `sha256:<hex>` of the exact bytes
`GET /allowlist` serves. The routes are unauthenticated reads:

| Route | Returns |
|---|---|
| `GET /allowlist/history` | `{"hostPrivilege":{"declaredBySeed","firstOperatorGrant"},"entries":[{"position","version","digest","published_at","signed"}]}`, oldest first |
| `GET /allowlist/objects/sha256/<hex>` | the exact bytes of a document in the history |
| `GET /allowlist/objects/sha256/<hex>/signature` | its operator signature as `text/plain`; 404 when unsigned |

A document's signature is the write token of the `PUT /allowlist` whose body is
exactly its canonical bytes, stored in the same write, so a signed write never
serves its document unsigned. A body that is not exactly the canonical bytes
replaces the document but stores no signature.

Where a client verifies the policy depends on the topology:

- A standalone TA: every operator write is a whole-document write, so every
  served document carries the operator's signature except the ones seeding
  produces, which carry no operator token. Fetch it from the `signature` route.
- A [replica set](ta-ha.md), one replica included: no served document carries
  one. History reports `signed: false` and the `signature` route answers 404.
  The operator's signature is on the chain's `policy` entry that set the
  policy, served at the replica's `/ha/chain` and, only with route publication
  on, at the router's `/.well-known/c8s/log`
  ([ta-ha.md](ta-ha.md#public-chain-and-mesh-ca-evidence)); `c8s verify
  --ta-images` verifies that chain
  ([verify.md](verify.md#verify-with-nothing-but-the-routers-address)).
  Before the first `policy` entry, a replica serves the seed from its measured
  launch configuration, which carries no operator signature.

`apply`, `add`, `edit` and `delete` write the whole resulting document — the
live entries with their change made — so the operator key signs every entry in
it, not only the ones the command names: read the diff the command prints
before confirming it.

`hostPrivilege` reports the host privilege the allowlist declared: an entry
declares it with `hostPorts`, a container `capabilities`, or a `host` mount
rule — a `nodeRootFile` rule names a measured node-image file and an
`fsVerityFile` rule pins a file's bytes, so neither declares any. A
`nodeService` mark is not counted: the host privilege a node service holds
comes from its pod spec ([Host privilege](#host-privilege)), and the record
shows its entry only where the entry also declares one of these.
`declaredBySeed` is whether the measured seed this TA booted on
declares any. `firstOperatorGrant` names, as `{"digest"}`, the document of the
first operator write that served a declaration — in the `workloads` section or
in a component set — the document it replaced did not serve, and is `null`
until one does; a write that moves a declaration to
another entry name grants nothing, and no later write clears the record. Both
last as long as the store: a TA restart that starts from an empty database
reports its seed again and no grant.

## Measured policy history

On a TDX node the plugin can extend RTMR[3] — a runtime measurement register
the node reports in its evidence — with each allowlist it pulls, before applying
it, so a verifier can replay what the node enforced since boot: proof of what it
enforced, not that it was acceptable. A document the node fails to measure is
not applied. How the register is seeded, journalled, and replayed is
[measurements.md](measurements.md#policy-history). A worker measures: its
image's policy turns it on, and `c8s worker stage` refuses one that does not.

An installed cluster's plugin does not measure, because checks that expect the bare seed reject a node
that measures: armTLS verifiers built before runtime extensions, a pin on one
fixed RTMR[3] value, and `c8s verify --image-policy-file` with an approver key.
It is a no-op on SEV-SNP, which has no runtime register. A node that cannot
measure keeps enforcing the policy it holds — at startup, the base allowlist
alone — and once it reaches the register's per-boot extend cap it takes no
further policy until it reboots.

A Pod CVM (`role: pod`, see [operator.md](operator.md#pod-cvm)) measures each
image digest it admits instead (`measure.rtmr3`, which excludes
`allowlist.pull.measure_policies`: a boot has one RTMR[3] writer). The journal
is seeded with the Pod launch key the initrd staged. The guest authenticates
the TA with the separate image and launch-file policy in its signed launch
configuration. Fetched policies affect admission without extending this image
journal, whose directory is never mounted into Pod containers.
`c8s pod-status serve` carries the retained image list in its armTLS
certificate. The guest exits when its register does not replay its journal.

## Pod image binding

Guest preparation stages each init and application container's pinned digest
from the signed Pod, with the injected endpoint's measured pin, keyed by
container name, so Pod admission never resolves a mutable image name. On every
NRI start callback, before measurement or an admission record, the plugin reads
the pinned manifest or index by digest and checks containerd's saved CRI
configuration digest and the active snapshot's parent layer chain against it,
binding the selected configuration and filesystem to the staged pin. The check
has a five-second deadline and bounded metadata and content reads; missing,
malformed, mismatched or over-limit evidence is an admission error, with no
measurement and no new history entry.
