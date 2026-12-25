# Launch configuration

The fields of the launch file a measured worker boots from, and the rules its
bytes must meet. How the launch binds the document into the worker's evidence
is [below](#launch-binding).

A worker runs a cluster's workloads while the cluster's Kubernetes control
plane runs outside every TEE. Its launch file, `worker.yaml`, carries no
signature and no launch key: the document's whole bytes are the worker's init
data, and the launch commits their digest. `c8s worker new` drafts one from its
flags and the Trust Authority (TA) pin and CA files they name, checks it under the rules below,
and writes it to `--out`, or to stdout without one.

## Document rules

- Exactly one YAML document, 1 byte to 1 MiB, with no unknown fields.
- No anchors, aliases, or merge keys.
- No duplicate keys, and every key is a string.
- Nesting at most 32 levels.

## Fields

Names below are YAML paths: `kubernetes.apiServer` is `apiServer` under
`kubernetes`. The document pins no measurement of its own: the `nodes` entry
that admits it names the worker image it is bound to
([below](#admitting-a-worker-document)).

| Field | Required | Holds |
|---|---|---|
| `schemaVersion` | yes | `c8s-worker/v1`. |
| `ta.address` | yes | The TA endpoint, `<host>:<port>`, the host a DNS name or an IPv4 address. A name is resolved by the clients that dial it, through the resolvers the worker image is built with, so it must resolve there. |
| `ta.measurements` | yes | One measurements JSON document ([measurements.md](measurements.md)), pinning the TA image to the launch file that VM boots with. Every entry must bind that file. |
| `ta.chain` | no | `<seq>:<hash>` of one entry of the Trust Authority replica set's chain ([ta-ha.md](ta-ha.md#what-nodes-pin)): the worker's Trust Authority pins then follow the builds the chain accepts, and every Trust Authority answer must name this entry. |
| `tlsSAN` | yes | The DNS name of the router's front-door certificate. The TA configuration `ta.measurements` binds must let a leaf carry it. |
| `router.hostnames` | no | Up to 100 lowercase DNS names the router serves. A non-empty list puts the baked front door in ACME mode at boot, and its certificate then also covers the hosts of the applied route manifest ([operator.md](operator.md#route-manifest)). |
| `router.acmeEmail` | no | Bare email address for the ACME account. Requires `hostnames`. |
| `router.acmeDirectoryURL` | no | An `https` ACME directory URL, for example a staging directory. Requires `hostnames`. |
| `router.maxRequestBodyBytes` | no | Largest application request body the public listener accepts. Default 1048576. |
| `router.maxTunnelConnectionsPerClient` | no | Most attest-pq tunnel requests one client address (IPv4 address or IPv6 /64) may hold open; a streamed response holds its slot until it ends. 1 to 65535. Default 512. |
| `router.proxyProtocolPeers` | no | Up to 64 CIDRs, IPv4 or IPv6, each in canonical form and narrower than `/0`: the L4 proxies whose PROXY protocol header the router's PROXY listeners take the client address from ([operator.md](operator.md#proxy-protocol)). Empty trusts none. |
| `router.longKeepAliveWorkloads` | no | Up to 64 distinct, exact static workload names. The router keeps idle HTTP connections to these workloads for up to 10 seconds instead of one. Repeat `c8s worker new` flag `--router-long-keep-alive-workload` for each name. |
| `kubernetes.apiServer` | yes | The API server's `<host>:<port>`, the host a lowercase DNS name or a unicast IPv4 address (private ones included), the port 1..65535 without leading zeros. No scheme, path, user or brackets. |
| `kubernetes.caCertificate` | yes | One PEM `CERTIFICATE` block without headers, holding a CA certificate, with nothing but whitespace before or after it. |
| `kubernetes.podCIDR` | yes | The pod range: IPv4, written as its network address and prefix length. |
| `kubernetes.serviceCIDR` | yes | The Service range, under the same rules, and `/30` or wider. |
| `kubernetes.clusterDNS` | yes | The cluster DNS Service's IPv4 address: inside `serviceCIDR`, and neither its network nor its broadcast address. |
| `nvidiaGPUModels` | no | Permitted NVIDIA hardware model strings at boot. Omit for the usual GPU CC and attestation checks; `[]` requires a worker without NVIDIA PCI functions. See [GPU models](#gpu-models). |
| `registryMirrors` | no | Up to 16 entries, each a `registry`, an `endpoint` and an optional `caCertificate`, for a site that cannot reach the registries its images name. `registry` is the `<host>[:<port>]` image references name, such as `ghcr.io`, at most once. `endpoint` is an `https` URL with an explicit `<host>:<port>` under the `kubernetes.apiServer` host rules, and no userinfo, query or fragment; plain `http` is refused. Its path, when present, replaces `/v2` as the registry API root. `caCertificate` holds PEM CA certificates, at most 16 KiB, that the mirror's serving certificate may chain to beside the system roots; certificate verification is never skipped. The mirror serves pulls by digest only and never resolves a tag. Image references keep naming the source registry and the NRI floor still admits images by digest, so a mirror can serve only the bytes the floor admits. containerd gives a mirror that asks for credentials the pull secret a pod holds for the source registry, so whoever runs a mirror is trusted with those secrets. |
| `imageCacheDisk` | no | `true` puts containerd's root, which holds every pulled image and every container's root filesystem, on the host's `confai-containerd` disk ([worker image launch requirements](../images/node-guest/README.md#launch-requirements)) instead of a tmpfs in guest memory. The worker encrypts that disk with a per-boot key but without integrity protection, so the host can alter or roll back those files after admission checked their digest, and nothing detects it. Default `false`; `c8s worker new --image-cache-disk` sets it. |

Neither range may reach into `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` or
`224.0.0.0/4`, overlap the other, or overlap a node subnet (`nodeCIDRs`) of
the TA configuration that `ta.measurements` binds.

## Backend connection reuse

Use `c8s worker new --router-long-keep-alive-workload=api` only if **every
routed port** of `api` keeps idle connections open for longer than 10 seconds.
A backend closing first can race a new request whose streamed body the router
cannot replay. List each rollout name separately. Agent and address backends
always retain the one-second default.

## GPU models

Use `c8s worker new --nvidia-gpu-model 'GH100 A01 GSP BROM'` with the usual
worker flags, repeating `--nvidia-gpu-model` for each allowed model. For a
CPU-only worker use `--no-nvidia-devices` instead. Alternatively, edit the YAML
**before admission**. On the intended hardware, take `hwmodel` only from GPU entries in the
successful verifier response (`.result.claims.nvidia_gpu.devices[]` with
`kind == "gpu"`). For example:

```yaml
nvidiaGPUModels:
  - "GH100 A01 GSP BROM"
  - "GB100 A01 GSP BROM"
```

A non-empty list requires at least one GPU. Every NVIDIA GPU visible to the
guest must pass the CC and attestation checks and match a listed string
exactly, including case, punctuation and spaces. Mixed listed models are
allowed. Use distinct, non-empty strings; retail names, patterns and device
IDs do not stand in for the verified string. NVSwitches must pass verification
but do not count as GPUs.

Use `nvidiaGPUModels: []` to refuse **any** guest-visible PCI function with
vendor ID `0x10de`, even an unbound function or a non-GPU device. If the
inventory cannot be read, the worker refuses startup. Only omitting the field
leaves GPU presence and model unrestricted. These checks gate GPU Ready and
workload startup locally; they do not publish a model claim to the cluster.

Admit the finished document with the worker image that enforces it. To allow
CPU-only and model-pinned workers in the same cluster, admit one document for
each. A previously admitted unrestricted document still permits its own launches.

## Admitting a worker document

The TA certifies a worker only under a node image entry bound to its exact
document. On a Trust Authority replica set, the operator writes it into the chain's
`nodes` entry ([ta-ha.md](ta-ha.md#the-chain)), and the command adds that
entry itself. For the first worker, the launch file may name an
[empty node set](ta-ha.md#starting-without-workers) declaring the worker's TEE
family. The command then creates the first nonempty set:

```sh
c8s ta ha accept-node \
    --url https://ta-1.example.org:8443 \
    --operator-key operator.key \
    --image-policy-file ta-pin.json \
    --worker-document worker.yaml \
    --worker-image worker-image.json
```

| Flag | Holds |
|---|---|
| `--worker-document` | The worker document, read once. Its `ta.chain` must name an entry of the set's chain, and its `ta.measurements` must pin exactly a Trust Authority build the chain accepts. |
| `--worker-image` | The worker image's measurements, as `c8s measurements derive` writes them: the TEE family of the set in force, and no launch binding. |

The entry certifies, under `schema_version` `"2"`, every node image the chain
certifies now (the TA configuration's `nodes` before the first `nodes`
entry), unchanged, followed by each `--worker-image` entry with
`launch_file_digest` set to the document's digest (SHA-256 on SEV-SNP, SHA-384
on TDX) and the digest's first 12 hex digits appended to its name.

Nothing is written if a check fails: the document breaks the rules above,
pins another chain or a Trust Authority build the chain does not accept, the set in force
already admits the worker image with this document, or an entry would bind no
launch. Otherwise the command prints, to standard error, the API server, the
CA's subject and SHA-256 fingerprint, the pod and Service ranges, the cluster
DNS address, the Trust Authority address and chain entry, the router's TLS SAN,
hostnames and PROXY protocol peers, the NVIDIA GPU policy, and the name of every
node image it would certify. It writes only
once you confirm them on standard input: any answer but `y` or `yes` (in any
case), or none, writes nothing. Workers launched with the same document need
no new entry; a changed document, such as one naming a new CA, is admitted
beside the old one.

A standalone Trust Authority certifies the node images its configuration's `nodes` names: add
the bound worker image entry there. On a replica set, every entry of the
configuration's `nodes` must bind a launch (`approver_key`, `launch_file` or
`launch_file_digest`), as every `nodes` entry of the chain does
([ta-ha.md](ta-ha.md#configuration)).


## Launch binding

The launch commits the document's digest, and staging then checks the document
against the report. `‖` below is byte concatenation:

| | TDX | SEV-SNP |
|---|---|---|
| Who commits the digest | The measured initrd, before `switch_root` | The launcher, at launch |
| Where it lands | The RTMR[3] seed, `SHA-384(0x00 * 48 ‖ SHA-384(document))`. A Trust Authority whose RTMR[3] is all zero also accepts `MRCONFIGID`, `SHA-384(document)`, set by its launcher ([cloud-ta.md](cloud-ta.md#under-a-kata-containers-runtime)) | `HOST_DATA`, `SHA-256(document)` |

On SEV-SNP the host sets that field, so a verifier has to pin a launch digest
of an image known to read it and to refuse a document that does not match. On
a managed-cloud CVM — the `az-` and `gcp-` platforms — the cloud stack owns the
field instead, which is why this flow is for a measured node image on
`bare-metal`
([measurements.md](measurements.md#where-the-evidence-comes-from)).

A Trust Authority holds its own launch file to the same fields, with one
addition. On TDX it accepts the file where RTMR[3] holds the file's seed,
which the `ta-guest` image's initrd extends, or where `MRCONFIGID` holds the
file's SHA-384, which a launcher such as a Kata Containers runtime sets, and
RTMR[3] is all zero
([cloud-ta.md](cloud-ta.md#under-a-kata-containers-runtime)). A worker
document is not read from `MRCONFIGID`.

The boot-time check order is [below](#staging-a-worker-document). A document
the launch did not bind leaves the worker with no staged output, and
`worker-stage.service` powers the VM off after its last retry.

## Staging a worker document

At boot, `c8s worker stage` reads the launch file the
initrd staged at `/run/confai/operator-pubkey` (`--document`) once. It
refuses, touching nothing, on an image without `/usr/lib/c8s/worker-image`.
It confirms through the node-local attestation API that a fresh, verified
self-report binds the document, and only then parses it under the rules
above. On TDX, RTMR[3] must hold the document's SHA-384 extended into the
zeroed register, followed by a prefix of the policies in the node's
measured-policy journal (`/run/nri-image-policy/measured-policies`), so a
rerun after the NRI plugin measured a policy still passes. On SEV-SNP,
`HOST_DATA` must be the document's SHA-256.

It then reads the Kubernetes bootstrap token from `--bootstrap-token-file`:
a regular file holding `<6 lowercase letters or digits>.<16 lowercase
letters or digits>` and at most one newline. The launch disk carries it
beside the document, outside the measurement. The node name is `n-` followed
by the node's primary IPv4 octets separated by hyphens, for example
`n-10-0-0-7`. A reboot at the same address rejoins the same Node.

Every template under `/usr/lib/c8s/worker/static-pods` is rendered with this
worker's `${NODE_NAME}` and `${POD_CIDR}`. Each may appear only as a whole
`<flag>=<placeholder>` element of a container's command or args, the rule
that fills the NRI floor's pins; a template naming either anywhere else is
refused. It writes:

| Output | Holds |
|---|---|
| `/run/c8s-node/ta.json` | The `ta.measurements` pin. |
| `/run/c8s-node/router/*` | The router settings `router.*` gives. |
| `/run/c8s-node/operator-pubkey` | The operator keys of the TA configuration `ta.measurements` binds, which the router verifies route manifests under. |
| `/run/c8s-node/tls-san` | `tlsSAN`. |
| `/run/c8s-node/image-cache-disk` | `imageCacheDisk`, `true` or `false`. `containerd-data-disk.service` runs after staging and opens the `confai-containerd` disk only on `true`. |
| `/etc/nri/conf.d/image-policy.yaml` | The image's NRI floor, pulling from `ta.address`, the credential role reaching the TA port, `podCIDR` and `serviceCIDR` as the mesh policy's cluster ranges, `clusterDNS` as its resolver, and its static-pod pins filled with this worker's values. Stage loads it as the NRI plugin will, and refuses one the plugin would refuse or that does not set `worker: true`. |
| `/run/nri-image-policy/node-ip` | The host's primary IPv4, the address the NRI inventory advertises. |
| `/run/kubernetes/bootstrap-kubelet.conf` | Mode 0600: `https://` and `kubernetes.apiServer`, verified against `kubernetes.caCertificate` alone, with the bootstrap token. |
| `/run/kubernetes/kubelet-config.yaml` | The kubelet's configuration: `kubernetes.clusterDNS` for the cluster domain `cluster.local`, the static pods' directory, no anonymous access or read-only port, and debugging, log, profiling and debug-flag handlers off, so the kubelet serves no exec, attach, port-forward, logs or checkpoint. What it still serves (`/pods`, `/stats`, `/metrics`) takes bearer tokens the API server reviews and authorizes. |
| `/run/kubernetes/manifests/*` | The rendered static pods. |
| `/run/kubernetes/kubelet.env` | `NODE_NAME`, and `NODE_IP`, the address in `node-ip`. |

Every output is removed first, and again if a step fails, so a document the
launch did not bind, one that breaks the rules, or a bad token leaves none.
`/run/kubernetes` is removed whole. A rerun in the same boot with the same
document and token writes the same bytes; under a running kubelet it
restarts the static pods.

## A worker's control plane

The worker image's static pods are the Cilium agent, kube-proxy and CoreDNS,
and, on a worker with an NVIDIA GPU, the NVIDIA device plugin and
dcgm-exporter, pulled by digest at boot. Stage leaves out a template annotated
`confidential.ai/gpu-only: "true"` when no PCI function has NVIDIA's vendor ID.
The device plugin advertises the GPUs as `nvidia.com/gpu` and hands each
allocation to the container as `k8s.device-plugin.nvidia.com/gpu` CDI devices;
dcgm-exporter serves GPU metrics on port 9400 of its pod. Neither reaches the
API server. The other three reach it with the kubelet's credentials, and
Cilium reads its configuration from the image
(`/usr/lib/c8s/worker/cilium/config.yaml`), not from the API. c8s's operator
and the Cilium operator run beside the control plane, outside the workers:
the operator's own pod would wait on a worker for the mesh endpoint its webhook
injects, and NodeRestriction keeps node credentials from the Cilium operator's
leader lease.

`c8s worker control-plane render --document worker.yaml --output-dir DIR`,
given the worker image build's `--hardware-platform`, `--kube-version` and
image flags, writes `DIR/cluster.yaml`, the objects the cluster holds for its
workers:

- the c8s-worker chart's CRD, namespaces, router, volumed DaemonSet and
  admission webhooks, with the webhooks at `https://<--webhook-host>:9443` and
  the operator's grants bound to the user `c8s-operator`; the router, pulled
  rather than baked, may run on any worker; volumed runs its own image on every
  node labelled `confidential.ai/worker=true`, which the worker's kubelet
  registers with, and is admitted as a node service
  ([volumes.md](volumes.md)); each worker's NRI plugin admits host privilege;
- the grants the static pods need, bound to every node;
- the grants a kubelet's join rests on, which only kubeadm binds: requesting a
  client certificate with the bootstrap token, and automatic approval of that
  certificate and of each rotation of it, so no admin approves a worker by hand;
- the Cilium operator's grants, bound to the user `c8s-cilium-operator`;
- the `kube-dns` Service, at `kubernetes.clusterDNS`, which sends each lookup
  to its own node's CoreDNS;
- the `kube-system/dcgm-exporter` Service, port 9400, in front of every GPU
  worker's dcgm-exporter. Whoever reaches it reads each GPU's utilisation,
  memory and power.

`c8s worker control-plane credentials --kubeconfig admin.kubeconfig
--output-dir DIR` writes `DIR/c8s-operator.kubeconfig` and
`DIR/c8s-cilium-operator.kubeconfig`: each key is generated there, and the
cluster's `kubernetes.io/kube-apiserver-client` signer issues its certificate
through a CertificateSigningRequest the command approves.

Run the operator with the same get-cert and mesh images supplied to the worker
image build and control-plane render:

```sh
c8s operator \
  --kubeconfig DIR/c8s-operator.kubeconfig \
  --webhook-host '<WEBHOOK_HOST>' \
  --get-cert-image '<GET_CERT_IMAGE>' \
  --mesh-image '<MESH_IMAGE>'
```

Replace the placeholders with the webhook host and image references used for
the render. `--webhook-config-name` and `--workload-claims-host-dir` default
to what a worker control plane always needs: the name `c8s worker
control-plane render` emits, and the worker image's fixed inventory
directory, which also holds the attestation-api socket the injected
c8s-cert sidecar uses with no in-cluster service account to fall back to. An
external webhook host requires the injection images; missing either stops
the operator at startup.

Copy `/usr/bin/cilium-operator-generic` from `quay.io/cilium/operator-generic`
to the same path on each control-plane host, matching the worker static pod's
Cilium version. Run one supervised instance beside each external control-plane
replica, using the generated
kubeconfig; `DIR` is the credentials command's `--output-dir` above:

```sh
/usr/bin/cilium-operator-generic \
  --k8s-kubeconfig-path DIR/c8s-cilium-operator.kubeconfig \
  --k8s-namespace kube-system \
  --ipam kubernetes \
  --identity-allocation-mode crd \
  --enable-l7-proxy=false
```

Its leader lease lives in `kube-system`, where the rendered grants authorize
it. Kubernetes assigns the pod ranges, and the operator uses the worker's
CRD identity allocation and L7 policy settings.

The image flags must be the worker image build's, so the router it renders is
the launch the release's component set pins.

The router Deployment defaults to one pod and `Recreate`. Use that strategy, or
`--router-node-ports` below, when only one worker is router-eligible: a surge
pod cannot bind the same host ports, so a roll that waits for it stalls. With `Recreate`, expect a front-door outage
while the replacement starts, and when its worker stops.

With a second eligible worker, `--router-rolling-update` sets `maxSurge: 1`
and `maxUnavailable: 0`. Send clients through a Service or load balancer that
tracks Ready endpoints on both workers; a client pinned to the old worker's
host port does not follow the new router.
[Ready](#a-new-router-is-ready) does not cover the router's identity or its
backends; verify the one and test an application route as well.

Each regular router container sleeps for 5 seconds before shutdown to let
endpoint removal propagate. This uses half the existing 10-second grace
period and runs no code in the container. On the **first roll** the existing
pod has no hook: it can stop serving before clients learn it was removed.
Later rolls can still drop requests if endpoint updates take longer than 5
seconds. Connections and attested
sessions do not migrate between routers; clients may need to re-attest.

In `acme` mode, only the pod requesting a certificate holds its HTTP-01
challenge tokens, and the other router pods ask it for one they lack
([routes-evidence.md](routes-evidence.md#acme-challenges-between-replicas)). So
validation may reach any router pod while the new one is not Ready, once both
run a release that does this. Roll onto the first such release, and back to one
before it, with `Recreate`: the new pod's own check before it orders and the
CA's validation otherwise fail when they reach the old pod, the new pod gets no
certificate and the roll stalls. With [NodePorts](#router-on-nodeports) port 80
reaches only the new pod, so those rolls need no `Recreate`. To switch back to
`Recreate`, omit the flag and apply the render with the same field manager so
`spec.strategy.rollingUpdate` is removed as well.

### A new router is Ready

In a roll that starts a new router while an old one serves
(`--router-rolling-update`, `--router-node-ports` or `--router-replicas`), the
new one is Ready once it has:

- fetched the routes: it applied the TA's manifest, or the TA stores none or
  pins no operator keys, as on a new cluster;
- in `acme` mode, a certificate for the launch hostnames and the manifest's
  hosts, except those that do not reach a router and those past the 100 names
  one certificate holds ([operator.md](operator.md#route-manifest)).

Once Ready, it stays so when the TA is out, when the manifest gains a host, and
when a renewal of its certificate fails. Three things take it out again:

- Its mesh identity expires, as in every other mode: the pod's mesh sidecar is
  Ready only while it holds a valid one. A TA that is out for longer than the
  identities last takes out every router.
- Its `acme` sidecar restarts. The router is back once its certificate covers
  the manifest's hosts of that moment, without waiting for a renewal that is
  due. A host the CA refuses keeps it out until the manifest drops that host.
- Its `ta-attest` restarts. The router is back once it has fetched the routes.

A router cannot tell a new cluster from a TA that lost its manifest or its
operator keys. Before each roll of a cluster that has routes, run

```sh
c8s routes show --url https://<TA_ADDRESS> --image-policy-file ta-pin.json \
  --operator-keys operator-pub.pem
```

and roll only if it prints the manifest, verified, and the configuration the TA
was last launched with holds the operator keys, which the command does not
show. If the TA answers that it has no manifest, or holds no keys, new routers
are Ready without routes: they replace the old ones, which keep the manifest
they applied, and answer application requests with 503 until the TA has both
again.
If the TA does not answer, or holds a manifest whose `notBefore` is still to
come, a new router is not Ready and the roll waits, the old routers serving but
for the one that `--router-replicas` stops first: roll before you stage a
manifest or after it applies.

### Several routers

With two or three router-eligible workers, `--router-replicas 2` (or `3`) runs
a router on each of that many, so the front door outlives the loss of one
worker. Clients must reach them through a Service or load balancer that leaves
out a worker whose router is down. The host ports keep two routers off one
worker: with fewer eligible workers than replicas the rest stay Pending, and
a roll never completes.

- A roll replaces one router at a time, and goes on once the new one is Ready
  ([above](#a-new-router-is-ready)). Until then one router fewer serves. The
  regular containers sleep before they stop, as in a rolling update.
- The PodDisruptionBudget `c8s-router` lets a node drain evict one router at a
  time.
- An attested session lives in one router. The others relay its requests, but
  when its router stops its client attests again, and a roll that changes the
  router's image, arguments or mounts relays nothing between old and new pods
  ([routes-evidence.md](routes-evidence.md#relay-between-replicas)).
- In `acme` mode each router orders its own certificate for the same names, and
  again after each restart, so a roll takes one per router. Let's Encrypt
  issues five for one set of names in seven days, whichever account asks, and
  allows one more about every 34 hours. The first certificates and the
  renewals count too, so with two routers that is at most two rolls a week,
  with three one, and fewer in the week the routers are new. A router refused a
  certificate stays un-Ready while the others serve, and it and the roll go on
  once the CA issues again.

The flag excludes `--router-rolling-update` and `--router-node-ports`. In `acme`
mode, switch a running cluster to it in two steps: roll its one router onto a
release whose routers answer each other's ACME challenges
([routes-evidence.md](routes-evidence.md#acme-challenges-between-replicas)), and
once that router is Ready, render the same release again with the flag. In the
other modes one render does both. To switch back, omit the flag, apply the render with the same field manager,
and delete `PodDisruptionBudget/c8s-router` in `c8s-router`, which the render no
longer holds. The single router rolls with `Recreate`, so expect its outage.

### Router on NodePorts

`--router-node-ports --router-revision <id>` publishes the router on
NodePorts instead of host ports, including the PROXY protocol listeners,
which the node then does not publish. With no host port, a surge pod fits
beside the old one on one worker; the strategy and drain sleeps are those of
`--router-rolling-update`. The containers are the default's, so the release's
router entry admits them unchanged.

| Service in `c8s-router` | Port | NodePort flag (default) | Selects |
|---|---|---|---|
| `c8s-router-https` | 443 | `--router-https-node-port` (30443) | Ready router pods |
| `c8s-router-acme` | 80 | `--router-acme-node-port` (30080) | the revision's pods, Ready or not |
| `c8s-router-candidate` | 443 | `--router-candidate-node-port` (30444) | the revision's pods, Ready or not |

Each router pod carries the label `confidential.ai/router-revision: <id>` and
the readiness gate `confidential.ai/router-verified`. Nothing in C8s sets that
condition: your rollout tooling verifies the pod through the candidate port,
then sets it with `kubectl patch pod --subresource=status`. The candidate port
selects a revision, not a pod: verify while the revision has exactly one pod,
none of them terminating, and patch only that pod's UID, for example with a
JSON patch whose first operation tests `/metadata/uid`. Until then the pod
is not Ready and the stable port does not route to it. With `maxSurge: 1` and
`maxUnavailable: 0`, the old pod keeps serving the stable port until the new
one is Ready.

A pod that replaces a lost pod, for example after an eviction or a node
restart, also waits for the condition. If it was the only router pod, the
stable port has no endpoint until your tooling verifies the replacement.

Keep the candidate port off the public network: it serves a router nobody has
verified yet. Send it only verification requests, never client credentials or
tenant data.

The gate controls availability, not trust. The host and control plane can set
the condition, and they control DNS and port 80, so they can also obtain a
WebPKI certificate for a key of their own. A client that needs to know it
reached the router must check its attestation on the same TLS connection it
sends requests on, for example with `c8s verify --mode attest-lb`; a valid
WebPKI certificate alone does not prove it.

Pass a new revision for each attempt: it changes the pod template, so the same
images roll again. The ACME HTTP-01 port reaches only the revision's pods. The
outgoing router completes a challenge during a roll only where both releases
answer each other's: the new pod then asks it for the token. Each new pod
requests a new certificate, which counts against the CA's duplicate certificate
limit. NodePort traffic is source-NATed, so the router sees a node address, not
the client's: its per-client rate and connection limits then apply to every
client entering through that node together.

To adopt the mode from host ports:

1. Apply the three Services alone. `c8s-router-https` routes to the current
   pod at once. Route public port 443 to it and public port 80 to the ACME
   NodePort; the router redirects plain HTTP to port 443. The ACME NodePort
   has no endpoint until the new revision's pod exists, so the current pod
   cannot renew through it.
2. Apply the router Deployment. The current pod serves until the new pod is
   Ready, but it has no drain hook, so requests can drop as it stops.

To roll back an attempt, apply the previous render's Deployment and Services.
To roll back the first adoption, apply the host-port render, route public
ports 443 and 80 back to the host ports, then delete the three Services.
To return to host ports later, apply the default render, which recreates the
router with an outage as above. Move clients back to ports 443 and 80, then
delete the three Services, which the default render does not hold.

The worker image's measured base admits its own static pods alone, so the
cluster needs one signed write before its first pod: the release's component
set, which carries the entries of the injected sidecars, the router and volumed
([allowlist-and-capabilities.md](allowlist-and-capabilities.md#component-sets)).

```sh
c8s allowlist components add component-set-<TEE>.json \
  --url https://<TA_ADDRESS> \
  --image-policy-file ta-pin.json \
  --operator-key operator.key
```

`component-set-<TEE>.json` is the asset of the release the worker
image was built from, for the CPU TEE the workers boot, `<TEE>` being `tdx` or
`sev-snp`; verify it against the `componentSets` of that release's signed
`release-statement.json`
([releases.md](releases.md#verify-an-allowlist-seed-and-component-set)).
`<TA_ADDRESS>` is the worker document's `ta.address`: the workers' Trust
Authority. `ta-pin.json` is your TA pin and `operator.key` the operator private
key. Until the write lands, a worker refuses every injected sidecar,
the router and volumed. Each API server reaches the operator at
`--webhook-host`, so a control plane with several replicas runs an operator
beside each. The control plane the workers join must also accept the bootstrap
token and run the client-certificate signer and approver, give each node a pod
range from `kubernetes.podCIDR` (Cilium's `ipam` is `kubernetes`), and deploy no
CNI, kube-proxy or cluster DNS of its own: a worker refuses them. A worker needs
no cloud controller manager: its kubelet joins untainted and reports the staged
`--node-ip` as the node's InternalIP. Keep each worker slot's IPv4 address
exclusive to one VM; stop or fence its previous VM before reusing the address.
The Node retains its labels, taints and pod range across boots, and pods may
remain assigned to it.

When upgrading workers that registered with boot-derived names, record their old
Node names before the upgrade. After stopping or fencing each old VM, delete its
exact old Node with `kubectl delete node <OLD_NODE_NAME>`. Do the same when a
worker is permanently removed or its address changes. Kubernetes and Cilium
clean up associated resources asynchronously; check their removal before relying
on the released pod range.

A k3s or RKE2 server prints its bootstrap token as `K10<hash>::<id>.<secret>`.
The worker's `--bootstrap-token-file` takes only `<id>.<secret>`: strip the
`K10<hash>::` prefix before writing the file.

### k3s and RKE2 control planes

A k3s server works as the control plane with `disable-agent: true` (no local
kubelet), `egress-selector-mode: disabled`, and `flannel-backend: none`,
`disable-kube-proxy: true` and `disable: [coredns, traefik, servicelb,
local-storage, metrics-server]`, since the worker image runs its own CNI,
kube-proxy and CoreDNS as static pods. Move the controller-manager,
cloud-controller-manager and scheduler ports (`kube-*-manager-arg:
[secure-port: ...]`) where the host already runs a Kubernetes of its own.

RKE2 needs the same settings, plus removing its bundled ingress-nginx; it is
less tested for this than k3s.

Every node credential, which a bootstrap token can mint, holds Cilium's agent
grants for the whole cluster, so Cilium identities and network policy separate
nothing a worker relies on: workloads authenticate each other over the attested
mesh.
