# Running a cluster

A C8s cluster takes its policy from operator private keys that never enter it.

Guarantee: [No privileged way in](guarantees.md#no-privileged-way-in),
[Routes are what the operator signed](guarantees.md#routes-are-what-the-operator-signed).

The platform operator is the person holding those keys; `c8s install` is the
command they run, `c8s operator` is the controller pod it deploys, and only the
person's keys authorize policy. For a workload, see
[workloads.md](workloads.md).

Kubernetes credentials come from the cluster's own control plane, which on
bare-metal runs outside every TEE and issues the kubeconfig `kubectl` uses
([launch-configuration.md](launch-configuration.md#a-workers-control-plane));
a measured node releases none.

## What an install deploys

`c8s install` renders the chart embedded in the CLI and runs
`helm upgrade --install`. `--platform` names the cluster's confidential VMs,
`aks-snp`, `aks-tdx` or `gke-snp`, and selects the
chart's `values-<platform>.yaml`. Each is node-as-CVM: the node is itself the
confidential VM, its pods processes inside it ([overview.md](overview.md));
dotted names here, such as `router.san`, are chart values. A release build
takes the component image digests from the published `c8s-cloud` chart of its
own version; any other build renders a chart directory it is given with
`--chart` ([releases.md](releases.md)).

| Resource | Role |
|---|---|
| `c8s-operator` Deployment and Service | Controllers and the two admission webhooks |
| `c8s-pod-injector`, `c8s-pod-validator`, `<release>-deny-host-namespaces` | Injection, its enforcement, and the host-namespace refusal |
| `c8s-attestation-api` and `c8s-nri-image-policy-worker` DaemonSets | Node-local evidence and the admission plugin |
| `c8s-router` Deployment, Service, and the `c8s-router` namespace | The public front door |
| One ingress NetworkPolicy per installed component | See [Network policies](#network-policies) |
| `c8s-volumed` DaemonSet, the `ConfidentialWorkload` CRD | Volumes with `--volumes` ([volumes.md](volumes.md)); the CRD backs `kubectl get cwl` |

Two inputs are policy rather than plumbing. `--ta-address` and `--ta-pin`
name the Trust Authority (TA) this cluster trusts and the guest it runs in, and the chart
refuses to render without them. The address is `<host>:<port>`: a DNS name
this cluster's components resolve, or an IPv4 address. `--operator-keys` pins the operator public keys
the router verifies route manifests under; without it the router uses the keys
the pinned TA serves. The TA takes its own write keys from
`c8s ta config new --operator-keys`. Use a distinct operator key set per cluster
and do not share operator keys across clusters. With a fail-closed policy, `--force`
overrides the guard for resolved platform images outside the available image policy.

Image preflight checks pod spec repositories, component and bootstrap digests,
and the authenticated allowlist fetched from the TA. It reports containers without
a current digest as unknown, including containers that have not started. An
unreachable TA leaves served coverage unknown. Image coverage is advisory:
runtime admission checks the full workload, and tags can change on the next pull.

Two more inputs describe this cluster's own network, which no
`values-<platform>.yaml` can set, so they go in a `-f` file.
`nriImagePolicy.mesh.resolver` is the DNS Service address a confidential
workload's pods resolve names through and no other address; on AKS and GKE
read it with
`kubectl -n kube-system get svc kube-dns -o jsonpath='{.spec.clusterIP}'`.
`nriImagePolicy.mesh.clusterRanges` is every pod and Service range this
cluster uses: the router's packet rules send a dial into these ranges over the
mesh and everything else out in the clear, so a pod in a range left out of them
gets a plaintext connection. They are the ranges `c8s ta config new
--pod-cidr` and `--service-cidr` name, the pod ones being what `--pod-cidr`
below declares to this install as well. The chart refuses to render without
both, `c8s install --allowlist-seed-out` included
([allowlist-and-capabilities.md](allowlist-and-capabilities.md#bootstrap)).

`--pod-cidr` is a range this cluster assigns pod addresses from, the one
`c8s ta config new --pod-cidr` names; repeat it per range. The TA dials a node
address for a sandbox's admission inventory, so install refuses a TA whose
node subnets reach a pod address: a pod inside that bound could answer as a
node's inventory. The ranges it checks are the ones the nodes publish in
`spec.podCIDR` plus the ones this flag declares, and every pod in the cluster
must answer inside them, which is what catches a wrong range.

Two kinds of cluster need the flag. An AKS cluster on Azure CNI Overlay, the
AKS default, publishes no `spec.podCIDR` on its nodes, so without the flag
install has nothing to check the node subnets against. A cluster whose CNI
owns IP allocation (Calico IP pools, Cilium cluster-pool, a CNI on its own pod
subnet) publishes a `spec.podCIDR` its pods answer outside of, so install
refuses the pod it finds there until the real range is declared. Read the AKS
range with
`az aks show -g <group> -n <cluster> --query networkProfile.podCidr`.

Every node agent and the router run on the cluster's confidential nodes alone:
the nodes carrying the labels `confidentialNodeSelector` names, which the stock
file sets to the labels the platform puts on a confidential node pool. Without
them a mixed cluster schedules the agents onto plain nodes, where they find no
TEE device and the install never becomes ready. Install refuses a cluster where
no node carries the labels, and checks host ports, images and the container
runtime on the labelled nodes alone. A node outside them runs no C8s node
agent, so the injector adds the same labels to the `nodeSelector` of every pod
it injects, beside the placement the pod declares itself. A pod that selects one
of those labels under another value is refused. The labelled nodes must admit
injected pods: a taint one does not tolerate, or a node affinity of its own
excluding those nodes, leaves it `Pending`.

A measured node image boots the chart its own build rendered, configured from
the worker document it launches with ([launch-configuration.md](launch-configuration.md)). `c8s install`
refuses nodes running RKE2's or k3s's own containerd, which the installer
cannot register the plugin with. It also refuses nodes reporting a containerd
below 2.3, the first release that passes a container's user to NRI plugins:
without it the admission plugin reads every container as uid 0, which holds no
mesh role, and refuses the router and every confidential pod. GKE ships
containerd 2.3 from 1.37.1-gke.1552000 on. Install warns about, but does not
refuse, nodes running containerd 2.3 before 2.3.8 or 2.4 before 2.4.3. That
containerd ignores the plugin's NRI failure policy, so a container whose start
check times out still starts there, and the plugin stops it after the fact
([guarantees.md](guarantees.md)). These checks read what the nodes
report while install runs. A node joining a cluster later on a containerd these
checks refuse shows up as refused pods instead, and one on a containerd that ignores the
failure policy gets no warning.

Images in a registry that needs authentication need a
`kubernetes.io/dockerconfigjson` Secret in the release namespace, named with
`--image-pull-secret <NAME>`; the chart adds it to every component's
`imagePullSecrets`. Digest resolution runs on your machine and uses your local
registry login instead.

`c8s uninstall` deletes the release, then sweeps host state the chart cannot:
the admission plugin's containerd registration, the `ARMTLS-MESH` chains and
ipsets, and idle `c8s volume attach` backstores. Each is one set per node, shared by every release, so uninstalling one takes them from
another. A bare `helm uninstall` leaves every node enforcing with no TA to
ask; `c8s uninstall --host-sweep-only` is what cleans those nodes.

## The `c8s operator` controller

The operator pod serves the pod injector and the pod validator, both
`failurePolicy: Fail` and both release-tracked, so a webhook never outlives the
Service behind it and a pod is rejected rather than admitted uninjected. The
webhook CA is minted at every start of the pod, with its key only in process
memory. Injection happens at pod CREATE; both webhooks also see
`pods/ephemeralcontainers` updates, which is what stops `kubectl debug` reaching
an injected pod's credential volume. A pod admitted while the webhook was
unavailable is never re-admitted, so at startup the pod deletes controller-owned
pods carrying `confidential.ai/cw` with no injected shape, and logs the ones no
controller would recreate. Its controllers create one headless Service
`c8s-<ENTRY>` per workload whose pod template carries `confidential.ai/cw`, and
mirror into `ConfidentialWorkload` status how many of its pods are Ready, read
as holding a certificate: the `c8s-cert-wait` gate exits only once one exists.
The CRD (`cwl`) is that status view and nothing else: injection reads pod
annotations and looks up no CR, and whether a pod's containers may run is the
node's and the TA's decision
([allowlist-and-capabilities.md](allowlist-and-capabilities.md)).

## Injection contract

Every pod created in a namespace the injector's selector admits is injected, so
the excluded set is the whole opt-out: the release namespace, `c8s-router`,
`kube-system`, `kube-public`, `kube-node-lease`,
`nriImagePolicy.policy.exemptNamespaces`, and
`controlPlane.webhook.extraExcluded`, which the chart defaults to
`local-path-storage`. The operator's startup reinjection sweep also skips the
provider and explicit exclusions. Provider pods remain subject to their image
repository policy and host-security admission checks.
Injection adds the memory-backed `c8s-certs` volume, mounted at `/etc/c8s/certs`
for the platform containers alone, and these containers ahead of the pod's own:

- `c8s-mesh`: the pod's mesh endpoint, carrying its traffic over armTLS
  ([armtls.md](armtls.md)).
- `c8s-cert`: get-cert, which obtains the first leaf before the application
  starts and then renews every 2h; the cadence rule is
  [armtls.md](armtls.md).
- `c8s-cert-wait`: a run-once gate holding the application containers until the
  first `tls.crt` exists.
- `c8s-secret`, `c8s-volume`: the fetchers, when the pod requests secrets or
  volumes ([secrets.md](secrets.md), [volumes.md](volumes.md)).

Those endpoints form the mesh, the armTLS traffic layer with its own identity
and guarantees; `c8s-mesh` is one pod's end of it ([armtls.md](armtls.md)).

Injection adds the inventory socket's supplemental group; the socket itself is
the node's, bind-mounted read-only into the pod's socket consumers by the
admission plugin as an NRI mount. `confidential.ai/cw` names the workload a pod
belongs to and selects the SAN get-cert requests, `c8s-<ENTRY>.<namespace>.svc`.
One string does all of it: `<ENTRY>` is the annotation's value, the workload
entry the TA matches, an adoption's id, and the Service suffix. A pod without
`confidential.ai/cw` is injected too but requests no SAN; the annotation becomes
mandatory as soon as the pod asks for secrets, volumes, discovery output, or a
renewal interval. `confidential.ai/c8s-san` only refines the SAN of a pod that
already carries it.

The TA signs a DNS SAN for any member pod on a node that requests one its leaf
DNS rules admit, so every name you add with `c8s ta config new --leaf-dns-name`
or `--leaf-dns-pattern`, the router's included, is open to all of them. A
client that trusts the mesh CA must not authenticate a peer by its hostname
([armtls.md](armtls.md#ta-issuance)). In front-door mode `ta` the router serves
such a leaf, so its clients authenticate it with attest-lb or attest-pq
([routes-evidence.md](routes-evidence.md)).

The webhook refuses a pod that occupies what injection owns — a reserved
container name, the credential volume or mount under another shape, host network
or namespaces, a pinned-mount annotation
([secrets.md](secrets.md#fixed-sidecar-mounts)) — and the validator rejects a
final shape that is not the injected one.

### Recover injected provider pods

After upgrading the chart, recreate affected provider pods through their owning
controllers to apply the namespace exclusions. With `kubectl` and `jq`, list
injected pods and their owners in the affected namespace:

```sh
namespace=gmp-system
kubectl -n "$namespace" get pods -o json | jq -r '
  .items[] | select(.metadata.annotations["confidential.ai/c8s-injected"] == "true") |
  [.metadata.name, (.metadata.ownerReferences[]? | select(.controller) |
    .kind + "/" + .name)] | @tsv'
```

For each affected pod with an owning controller, replace `POD_NAME` below with
its name and delete that pod. Its controller creates a replacement using its
pod template and the updated admission rules. Recreate a bare pod from its
source manifest through your normal deployment procedure.

```sh
kubectl -n "$namespace" delete pod POD_NAME
kubectl -n "$namespace" get pods -w
```

## The TA is a singleton

The TA runs as one VM outside the cluster, which `c8s ta config new` writes the
configuration and the pin for. On an AKS or GKE cluster that VM runs on
hardware you hold rather than on the cloud, and
[cloud-ta.md](cloud-ta.md) covers its placement, its flows and its node
pins. Its state is in that VM: the mesh CA key is
generated inside the process and written nowhere, released secrets live in
process memory, and the allowlist and route manifest live in a store on a
tmpfs. Any restart is a re-bootstrap:

- The replacement process mints a new CA key. Member pods stay bound to the key
  their first issuance recorded, so all of them must be recreated, the router
  included.
- Operator-written workload entries, every stored secret — every encrypted
  volume's key blob included — and the route manifest are gone; only the
  configuration's own workloads are served again, and each node keeps serving
  the policy it last applied
  ([allowlist-and-capabilities.md](allowlist-and-capabilities.md)). For its
  clock-skew window (30 seconds) it also refuses operator tokens, having
  forgotten which were spent.

Recovery re-applies all of it: the operator's workload entries with their
`secrets` grants and mount rules (`c8s allowlist upload` of a saved
`c8s allowlist export`, or `c8s allowlist apply` per entry), the route manifest
(`c8s routes add --new`, which an empty store needs), and every secret from its
escrow file (`c8s secrets put <PATH> --from-file <ESCROW>`). An encrypted
volume opens once its consumer's entry and its key are both back
([volumes.md](volumes.md#keep-the-escrow-file)).

## The router

The router is the cluster's only public entry point, in its own `c8s-router`
namespace. Its pod holds nginx, `ta-attest`, the allowlist-route proxy and the
member shape the chart renders rather than injects. The `ta-attest` container
provides the `c8s ta-attest` command's router services. Its front-door mode
selects what terminates public TLS: `ta` on an installed cluster, and on a
baked node whichever its signed launch file names:

| Mode | Credential | Attested handshakes |
|---|---|---|
| `ta` (default) | A TA-issued mesh leaf; the key stays in the pod's TEE | attest-pq and attest-lb |
| `acme` | A multi-SAN WebPKI leaf the in-pod `c8s acme` sidecar obtains over HTTP-01; TEE-held, `bare-metal` only | attest-pq and attest-lb |

The two attested handshakes, attest-pq and attest-lb, are
[routes-evidence.md](routes-evidence.md)'s. The mode is a trust statement:
`ta-attest` commits it into both transcripts and refuses attest-lb unless the
serving key is TEE-held, since a host holding the key could terminate a client's
TLS with the same leaf. For the same reason `c8s allowlist` and `c8s routes`
refuse a front door outside mode `ta`, wanting a direct TA URL.
In mode `ta` attest-lb binds the mesh identity leaf, which is the leaf nginx
serves; a mesh leaf or CA outside its validity window is a credential failure,
503 `binding_unavailable`. In mode `acme` it binds the leaf
`--serving-cert-file` names and refuses with 503 `serving_leaf_rejected` while
that leaf is outside its validity window or served with a chain that has
expired. In mode `ta`, an expired intermediate in `tls.crt` gets
`serving_leaf_rejected`, and a `tls.crt` chain block that does not parse gets
503 `binding_unavailable` from attest-lb; `/readyz` and attest-pq are
unaffected.

ACME issuance covers the names the sidecar is configured with — a baked node's
launch file `router.hostnames`
([launch-configuration.md](launch-configuration.md)) — plus the hosts of the
applied route manifest ([Route manifest](#route-manifest)), and never one
outside that set. `router.hostnames` turns ACME on: with none the sidecar
stands by, whatever the manifest holds.
It keeps one certificate for those whose public challenge path reaches this
router, probing each with a one-off token first, so an unreachable name blocks
no other. The path may reach any pod of the router
([routes-evidence.md](routes-evidence.md#acme-challenges-between-replicas)).
The certificate is kept while it covers the reachable names, renewal fires at
two thirds of its lifetime, and a covered name that stops answering is dropped
only in the last sixth — so moving a production hostname needs its challenge
path on the new router while HTTPS still reaches the old one.
An `acme` router pod is Ready only once the sidecar serves a CA-issued leaf, so
delayed or failed issuance keeps it un-Ready rather than restarting it; the
rollout wait in [upgrade.md](upgrade.md#5-run-the-upgrade) includes issuance.

### Unauthenticated reads

The router answers these reads to anyone who reaches it, with no
authentication:

- `/v1/discovery`: the discovery document, holding the router's TA-issued
  mesh leaf and its issuance evidence. In mode `ta` that leaf is the serving
  certificate; in mode `acme` it is not.
- `/.well-known/mesh-ca.pem` and `/.well-known/ta-cert.pem`: the mesh CA
  certificate and that mesh leaf.
- `/allowlist` and `/allowlist/`: the TA's allowlist API
  ([Built-in allowlist route](#built-in-allowlist-route)).
- `/.well-known/c8s/ca-evidence`: the TA's mesh CA certificate and its TEE
  evidence ([ta-ha.md](ta-ha.md#public-chain-and-mesh-ca-evidence)).
- `/.well-known/c8s/routes` and `/.well-known/c8s/log`, only with route
  publication on (`router.routePublication.enabled`, off by default in the
  cloud chart; the worker chart and node image turn it on): the signed route
  manifest and the replica set's chain. The chain names every policy the set
  has served, the node pins, the replica endpoints and the paths and
  sealed-value hashes of operator secrets.
- `/healthz` and `/readyz`: the router's probes.

The attestation and tunnel endpoints under `/.well-known/c8s/` also take
requests from anyone; the client authenticates the router through them.

The allowlist and the chain are public on purpose: each entry's launch
specification and grant paths are what a client verifies before it trusts a
workload. Never put a secret value in an entry's command line, environment or
grant paths.

### PROXY protocol

A baked node's router also listens on two PROXY protocol ports, published on
the same host ports: `8444` serves the HTTPS front door and `8081` the `:80`
server (HTTP-01 and the redirect). Direct clients keep using `443` and `80`.
To put an L4 proxy in front, have it send PROXY protocol v1 or v2 to these
ports, for example HAProxy's `server router NODE_ADDRESS:8444 send-proxy-v2`,
where `NODE_ADDRESS` is the worker's address. Then list the proxy's addresses
in the launch file's `router.proxyProtocolPeers`
([launch-configuration.md](launch-configuration.md)). `c8s ta ha accept-node`
prints the list for the customer to approve.

nginx relays no request from a TCP peer outside that list: it closes the
connection without a response. A request it cannot parse still gets nginx's
error status, as on the direct ports. For a trusted peer, the header's
source address becomes the client address: the per-client rate and connection
limits then apply to each real client rather than to the proxy (an IPv6
client by its /64, as `ta-attest` meters it), and `ta-attest` and
application backends see it in `X-Real-IP` and
`X-Forwarded-For`.

The trusted proxy is host-operated, so it can set any client address. The
router uses that address only for limits and forwarded headers. It plays no
part in authentication, attestation, certificates or the connection binding.

### Route manifest

The TA stores one operator-signed `c8s.routes/v1` manifest at `/routes`, in the
same store as the served allowlist, so it shares its lifetime; there is no route
seed. `ta-attest` polls `GET /routes` every `router.routing.pollInterval` (30s)
over armTLS against the same TA pins, verifies the manifest's write token under
the operator keys, and routes by nothing else. A baked node takes those keys
from the TA configuration its document pins; elsewhere they are Kubernetes
configuration, so whoever controls that can sign routes of their own —
detectable only by pinning the route digest or the operator keys.

- Until a manifest is applied, application requests get 503; an applied manifest
  keeps routing them however stale it is. `/readyz` stays 503 until the first
  fetch settles: a manifest is applied, or the TA has none or pins no operator
  keys. Router pods are probed there where a roll starts a new one while an old
  one serves (`router.replicas`, `router.rollingUpdate`, `router.nodePorts`;
  [when a new router is Ready](launch-configuration.md#a-new-router-is-ready)).
  With `Recreate` no old router serves meanwhile, so nginx is probed at
  `/healthz` and does not wait for the first fetch, while a monitor of the
  public `/readyz` sees 503 until then. What the attested handshakes refuse, and
  when, is [routes-evidence.md](routes-evidence.md).
- A request whose `Host` is not a manifest host, or whose path matches no route,
  gets 404. The router's own paths are never routed by the manifest.
- On an `acme` front door every manifest host is also a certificate name: a new
  public hostname is its DNS record and one signed manifest write, ordered
  within about a minute of the router applying it. A pattern names a host
  suffix, so it adds no certificate name. A covered host that stops reaching
  this router holds back new names until it leaves the manifest or the
  certificate's last sixth, and a host the CA refuses fails every order until
  it leaves the manifest. The one certificate holds 100 names: the launch
  hostnames first, then manifest hosts in name order, and the sidecar logs the
  names it leaves out.
- A workload backend is dialed as a mesh client: the peer must present a leaf
  chaining to the mesh CA, carrying that route's workload name, and that entry
  must be the same in the allowlist its leaf is stamped under as in the one
  the router's own leaf is stamped under. When the two digests differ the
  router fetches both documents from the TA's allowlist history
  (`/allowlist/objects/sha256/<hex>`, cached by digest) and compares the
  entry together with the document's `components` section. A failed check is
  502 `backend_digest_mismatch`: the entry or components were redefined, the
  entry is missing from either document, or a document cannot be
  fetched. No backend is reached in plaintext. When `--expected-workload` is
  set, a router leaf without a matching stamp is refused with 503
  `binding_unavailable` before handshakes, key requests, or readiness succeed;
  only when `--expected-workload` is unset does an unstamped router leaf bind
  no policy digest and check the name alone.
- An allowlist write therefore refuses only the backends whose entry it
  removed or redefined (or all workload backends while a `components`-section
  change rolls through leaves), from the router's renewal or the backend's, whichever
  comes first, until both carry the new definition. The slower of their
  `--ca-watch-interval`s, plus half an interval of jitter, plus one issuance
  bounds that; with the watch off it lasts until the next scheduled renewal.
  A backend under an entry the write added is accepted once the router's
  leaf renews under it. A router renewal under another allowlist digest refuses
  pinned requests: bound sessions, except requests of following attest-pq
  sessions that name the new digest, and requests carrying
  `X-C8s-Expect-Allowlist` get 503
  `router_digest_changed`. Other requests are forwarded under the renewed
  digest, subject to the per-backend entry check.
- An allowlist write takes effect on nodes `--allowlist-node-delay` (TA flag,
  90s) after the TA adopted it, timed on the TA's monotonic clock. The TA
  issues certificates under it at once, and router certificates
  (`--router-cert-ttl`, 1 min) last less than that, so any router still
  serving advertises it before it takes effect. A write replaced before it
  takes effect never does. After a TA restart nodes wait a full delay for any
  allowlist. When its certificate expires the router
  retires every backend pool and dials nothing until it renews. get-cert also
  withdraws the router's credentials when the TA refuses to renew them because
  the node image is no longer admitted (403 `measurement_denied`), and at
  the end of their lifetime counted on the pod's monotonic clock, whatever the
  wall clock says. The router's `--ca-watch-interval` is 10s, so its stamp
  follows a write within seconds.
  After withdrawing credentials, get-cert retries issuance with jittered
  exponential backoff from `--initial-retry-interval` (2s by default). A successful
  issuance resets that backoff; TA refusals use their separate backoff.
  Its nginx supervisor checks credentials every five seconds, stops nginx on
  withdrawal, and starts it again when all served credentials are readable.
  Readiness fails while nginx is stopped. An unexpected nginx exit terminates
  the container for kubelet to restart.
- nginx's access log is one JSON line per response with status 429 or 5xx,
  `{"level":"info","msg":"front door response","status":502}` on the
  container's standard output, and names nothing of the request: no client
  address, request line, host or user agent. nginx writes the lines in
  batches about once a minute, so a line's time does not tell which request
  it belongs to. Count the front door's refusals and failures from it.
- With the front door in `ta` mode the serving certificate is the router's
  mesh certificate, so a client pinning it attests again at every renewal.
- An attested session routes only by the manifest and the router allowlist
  digest its handshake bound, or, for a request of a following attest-pq
  session, those the request names. Once neither holds the router answers
  503. That refusal ends a strict attest-pq session, the default, and its
  clients attest again. A following session survives it; to change routes or
  the allowlist without one, have its clients name the next digest before you
  apply it
  ([routes-evidence.md](routes-evidence.md#continue-across-a-change)).
- `--session-ttl` and `--session-max-age` (5 min and 5 h by default) bound an
  attest-pq session's idle time and lifetime; ta-attest refuses to start with a
  maximum age above 24 h. The bundle states both to clients.
- An attest-pq session and its replay window live in the memory of the router
  replica that ran its handshake, its owner, and end when that replica stops;
  its holders then attest again. Any other replica relays a tunnel request for
  it to the owner over the mesh, so a load balancer needs no stickiness
  ([routes-evidence.md](routes-evidence.md#relay-between-replicas)).
  ta-attest finds the other replicas through `--relay-peers`, the headless
  Service `<release>-router-relay`, and answers them on `--relay-port` (8803),
  which a NetworkPolicy opens to router pods only. Without either flag the relay
  is off, and another replica's session gets 401 `channel_error`. The charts
  run one router by default, so requests are relayed only with the worker
  chart's `router.replicas` above 1, or while its rolling update
  (`router.rollingUpdate` or `router.nodePorts`) runs the old and new pods side
  by side; the old pod's sessions end when it stops. A `Recreate` rollout
  relays nothing. A replica relays only to replicas whose mesh leaf names the
  same workload as its own, so a rollout that changes the router's image,
  arguments or mounts relays nothing either: each pod answers the other's
  sessions with 401 `channel_error` at once. Tunnel responses
  stream, so `--backend-timeout` bounds a tunnelled request until its response
  ends ([routes-evidence.md](routes-evidence.md#the-attest-pq-tunnel)).
- A router refuses, until it restarts, any revision below the highest it has
  accepted — one waiting for its `notBefore` included — and the same revision
  with different bytes. A TA reset lets a lower revision be stored, so write
  above the highest any router accepted.

### Pattern rules

A manifest may also carry `patterns`, a list of rules that route by agent
identity instead of by a fixed host:

```json
"patterns": [
  {"hostSuffix": "agents.example.com", "workload": "opencode", "port": 4096}
]
```

A request for `<label>.agents.example.com` goes to a pod CVM whose leaf
carries the workload `opencode` and a client document digest H with
`<label>` as its agent label: the lowercase RFC 4648 base32, without
padding, of the first 16 bytes of H (26 characters). The TA stamps H only on
the leaf of a pod whose claims it verified
([certificate extensions](certificate-extensions.md)). Adding an agent
needs no manifest write. Write the rule with
`c8s routes add-pattern --host-suffix <suffix> --workload <name> --port <port>`
and remove it with `c8s routes rm-pattern --host-suffix <suffix>`.

- Each host suffix appears once, and leaves room for the label: at most 226
  octets. An exact host in `hosts` shadows the pattern; the router's own
  paths are never routed.
- The router finds the agent from Kubernetes: it watches pods and indexes each
  Ready pod that publishes a `confidential.ai/client-document` annotation
  (its label) and the provider's `confidential.ai/pod-cvm-endpoints`
  annotation (the host:port published for `app-<port>`). It dials that
  endpoint directly, with no Service in between. When several pods publish
  the same document, the oldest one wins.
- None of that is trusted. The dial is a mesh handshake that requires the
  workload and the label in the peer's leaf; a wrong or forged annotation
  costs a 502, never a request at the wrong agent. A label no pod publishes
  gets 404.
- The router's upstream identity (`ta-attest`) carries its own TCP out of
  the router pod uncaptured, wherever it goes: a pod CVM's endpoint lies
  outside the cluster's ranges, on whatever port its cloud published, and a
  captured dial would be wrapped in a second mesh handshake. Every
  connection that identity opens authenticates its peer. nginx and every
  other container of the pod stay captured.
- The router's service account may get, list and watch pods cluster-wide.

### Built-in allowlist route

The chart publishes the TA's `/allowlist` API through the router, as an exact
`/allowlist` location and an `/allowlist/` prefix, so a lookalike path is not
exposed. An in-pod proxy holds
the TA to the endpoint and pins the admission plugin bind-mounts for a container
holding the credentials platform role, refusing a flag naming another; on an
install they come from `--ta-pin`. Reads stay unauthenticated at the TA; a
write still needs the body-bound operator token, and the operator private key
never enters the cluster. nginx rate-limits the route per client and in
aggregate, in each router pod. Both bounds are nginx's: the TA limits per source
IP and sees all of a router pod's clients as that pod's, so only nginx's
aggregate bound stops them draining the bucket operator writes through that pod
share. Each router pod has its own bucket, so the TA can see the aggregate once
per router.

## Pod CVM

A pod CVM boots a measured image that runs one pod and joins no cluster. It is TDX only: the pod
role measures each container image it starts into RTMR[3], and SNP has no
register a guest can extend after launch, so an SNP image manifest is refused at
signing and in the guest. Cloud launches a pod CVM from a Pod manifest through
its API or console with this guest contract. For automatic placement from
Kubernetes, enable the optional [Pod CVM provider](pod-cvm-provider.md): it
signs the scheduler-assigned Pod, launches its Cloud VM, projects attested
status and owns cleanup. The provider requires explicit `taAddress` and
`taImagePolicyFile` configuration, plus a guest image and Cloud launch
contract accepting `c8s-launch/v2`. Follow its [configuration and upgrade
requirements](pod-cvm-provider.md#platform-configuration). The manual commands
below use the same guest contract.

```sh
c8s launch-config new-pod --out pod1 --cluster-id demo --name pod-1 \
  --image-manifest manifest.json \
  --ta-address ta.example.com:8443 --ta-image-policy-file ta-pin.json
```

This writes a generic `role: pod` document, naming no pod, signed by a separate pod launch key
(`pod1/pod.key`, or an existing key passed with `--launch-key`), recorded in
`podOperatorPublicKey`; the initrd binds its exact bytes, and workload
measurements extend that key's seed. The TA is reached at `--ta-address` and
authenticated with the exact image/launch-file policy in
`--ta-image-policy-file`. The signed document carries both TA values and no
pod, allowlist entries or mesh peers: the guest refuses a document that
carries any of them. Re-signing it after an edit
requires the Pod launch key.

At a site that cannot reach the registries its images name, repeat
`--registry-mirror <registry>=<url>`, for example
`--registry-mirror ghcr.io=https://10.0.0.10:5000/v2/ghcr.io`, and add
`--registry-mirror-ca ghcr.io=<pem file>` when the mirror's certificate chains
to a private CA. The signed
document's `registryMirrors` follow the worker document's
[rules](launch-configuration.md#fields), and stage writes them as containerd
host files before the guest's runtime starts.

The guest starts only its attested status service: no container runtime,
admission plugin or kubelet runs until a pod is assigned, so nothing can start a
sandbox or container before then.

The launcher first verifies fresh guest evidence and an empty measured list,
then fetches `GET /v1/assign/nonce` and signs one `POST /v1/assign` with the Pod
launch key. The signature binds the verified serving key, nonce, manifest,
allowlist entries and mesh peers. The entries are a `c8s.allowlist/v1`
document, which may be empty. They are the base allowlist, in force before TA
responds; the plugin also admits entries fetched from the authenticated TA. A
failed initial pull leaves the base in force while polling continues, and a
failed refresh keeps the last applied TA policy. Neither source gets a
node-TCB exemption. The pod role measures started images only and refuses a
baked configuration that also sets `allowlist.pull.measure_policies`. The launcher must persist those exact signed
bytes before sending them. A lost reply requires recovery of the same intent;
it does not authorize signing for a different serving key or assigning another
VM. The client API separates `Prepare` from `Send` for this boundary.

Acceptance records the signed assignment in root-only guest RAM before changing
policy or publishing its manifest. Status-service restarts recover this record,
even if the serving key rotates, and refuse further assignments with HTTP 409.
The guest installs the assigned runtime policy, starts containerd, which launches
the admission plugin with it, waits for the plugin to report the assigned pod
registered, publishes the manifest and starts the kubelet last, so the kubelet
never reads a manifest the plugin is not guarding. Startup delays are retried
within the installation deadline. Assignment recovery never replaces a published
manifest or policy; it starts the same units again, which is idempotent.
Assignment state lasts for this boot; a reboot needs a new VM allocation.

Within that boot, a restart of the admission plugin, including a containerd
restart that drops its connection, ends the Pod identity: the plugin keeps its
admission history only in its own process, so it stops the Pod's running
containers, admits no further start and issues no credentials. It records the
end on the boot's tmpfs beside its boot marker, so a later plugin of the same
boot still reports it, and the status service reports the Pod `Failed`,
whatever the kubelet's own phase; the provider persists that as `Failed` with
reason `PodIdentityEnded` and stops the Pod. While the plugin cannot be
reached, the status service answers 503 rather than the kubelet's cached
status. Allocate a new Pod CVM. While it runs, the plugin keeps the last
authenticated TA policy during an outage and refuses older policy versions.

Assignment nonces have no time expiry and are forgotten on service restart.
A guest that holds a Pod issues none: `GET /v1/assign/nonce` answers 409 naming the
Pod's UID, as a refused assignment does.
Once the Pod identity has ended, both assignment routes answer 503 instead.
The service keeps at most 256 unused nonces, oldest first; issuing one more
discards the oldest, and an assignment under a discarded nonce is refused as
not issued. A launcher that loses its nonce this way obtains a fresh one. The
launcher must retire an unavailable target within its verification budget;
generic boot itself has no wait deadline.

The pod manifest requires `metadata.uid` and a canonical SHA-256 digest on every
init and application image; the guest stages these pins by container name
([Pod image binding](allowlist-and-capabilities.md#pod-image-binding)). Volumes
must be `emptyDir` with `medium: Memory`, so pod state stays in VM memory
whether or not a scratch disk is attached. Host namespaces, `hostPort`,
`hostIP` and privileged containers are refused. Containers may run as root: the
CVM runs this one pod, and the runtime's
[privilege floor](node-exec-mode.md#the-privilege-floor) still bounds
capabilities and grants neither `SETUID` nor `SETGID`. The image runs
containerd and a standalone kubelet (`podcvm-containerd`, `podcvm-kubelet`), started by `c8s pod-status` once a pod is assigned, and does
not require the scratch disk. The kubelet listens on
loopback only, and sets `makeIPTablesUtilChains: false`: the admission plugin
owns the guest's packet rules, and a kubelet utility chain would make it refuse
the pod. `c8s pod-status` serves guest status over armTLS on `:8443`, and exits
when it cannot confirm the measured launch key, a register that replays no
prefix of its journal included. The measurement journal stays inside the guest:
pod containers get no node credential-client mounts or sandbox-token service.

Every pod gets the image's measured mesh endpoint as its first native init
sidecar; do not supply a platform sidecar in the manifest. The endpoint image is
the one the measured floor pins by digest, pulled by that digest when the pod
starts. The guest keeps the
baked mesh policy with the endpoint role alone and no exempt namespace, so the
privilege floor covers every container, and admission requires that policy and
verified packet capture. A guest-owned broker obtains the endpoint's TLS
credentials from the TA with fresh evidence over the complete admission history;
only the endpoint mounts the broker's credential volume, read-only, and
applications get neither those keys nor the guest's evidence services. The
endpoint becomes ready only once it holds valid credentials, so base-policy
applications can start while the TA is down but cannot open mesh connections.

The TA must explicitly authorize the Pod image and launch key. Pass
`--pod-image-policy-file pods.json` to `c8s ta config new`; the file names
TDX MRTD, RTMR1, RTMR2 and the exact Pod public-key PEM bytes. Its contents
become the optional `podImagePolicy` in the measured TA configuration.
Changing that policy requires generating a new TA launch file and pin, then
relaunching the TA and updating clients' trusted pin. Node launch documents and
Helm values cannot grant Pod issuance authority. Omitting `podImagePolicy`
disables Pod issuance; an explicitly supplied policy file must be nonempty
and valid. Pod keys must differ from node and operator authorities.
The TA workload policy must also list every measured digest, including the
mesh endpoint. A mesh-only bootstrap snapshot can get an unnamed membership
certificate; a workload name requires a unique match of the complete retained
history, including exited init containers. This profile does not authorize
secret release from the TA store ([Pod CVM issuance](armtls.md#pod-cvm-issuance)).
To serve Pod CVM secrets from your own KMS, pass `--kms-url` and
`--kms-tls-key-sha256` as well ([pod-secrets.md](pod-secrets.md)).

The assignment's `meshPeers` list each known destination's exact IPv4 address
and TCP port; an empty list permits no outbound peer. A signed peer tuple always
requires mesh authentication and never falls back to plaintext; a different
port on the same IP is an ordinary destination. To expose an application,
declare its TCP `containerPort` in the signed manifest and map Cloud's
external endpoint to that guest port; traffic is mesh-authenticated before it
reaches the application. Do not map to the internal capture listener or add a
`hostPort`. The router discovers a pod CVM's endpoint for a
[pattern rule](#pattern-rules); nothing else does. Other IPv4 TCP/UDP
traffic leaves with the CVM's source address; guest-local services and IPv4
link-local addresses stay blocked for applications and the endpoint alike.

The standalone kubelet uses `/run/c8s-pod/resolv.conf`, which pod preparation
renders from the upstream resolvers the measured image names under
`/etc/systemd/resolved.conf.d`; neither the guest-local stub, a cluster DNS
address nor a resolver the host's DHCP supplied reaches the pod, and
preparation refuses to stage a pod when the image names no remote IPv4
resolver. Pod preparation sets `dnsPolicy: Default` and drops `dnsConfig`
overrides. The
kubelet applies the runtime's default seccomp profile to every container whose
manifest names none, and the admission plugin refuses a container that opts out
of filtering. Before
containerd starts, preparation stages the baked CNI template under
`/run/c8s-pod/cni` with bridge and veth MTU set to the smallest of 1500, the
default-route interface MTU and any explicit default-route MTU cap. The route
must be one live IPv4 main-table unicast default, or preparation stops. This is
a startup snapshot, not path-MTU discovery: smaller bottlenecks beyond the guest
still need working PMTUD.

Use HTTP probes of the application's own path and port; the guest rewrites them
through the endpoint's health listener. TCP and gRPC probes, HTTP probes with a
custom host or headers, HTTPS probes and HTTP lifecycle hooks are refused, as
on a node. Exec probes and exec lifecycle hooks are refused for every mesh pod,
on a node or in a pod CVM: neither starts a process in a running container
([node-exec-mode.md](node-exec-mode.md)).

## Existing workload adoption

`c8s install --workload-ref <ENTRY>=<namespace>/<kind>/<name>[:<port>]` adopts a
workload that is already running. After the release is ready the CLI patches
each named pod template with `confidential.ai/cw: <ENTRY>`; the rollout goes
through the webhook, and the operator pod creates the `c8s-<ENTRY>` headless
Service. `--upstream <ENTRY>` builds the first route manifest, routing `/` on
every `router.san` name to that workload's Service and port. With
`--operator-key` (the signing key, not the pinned `--operator-keys` bundle)
install stores it on the TA; without one it goes to `--routes-out`, and the router
answers 503 until stored.

Install also writes one workload entry
per adopted workload, named `<ENTRY>`, declaring every container of its pod
template with exact mounts. The TA stamps that name on the pod's leaf, which is
what the router requires of a workload backend, with the same entry as in the
allowlist its own leaf is stamped under ([Route manifest](#route-manifest)). When two entries describe
one pod, the TA stamps neither name, and the router answers 502 for that backend
at runtime. A template with other mounts, a `subPath`, or secrets and volumes
gets an any-mounts entry and a warning; for the `--upstream` workload install
refuses, so write that entry yourself
([allowlist-entries.md](allowlist-entries.md)).

## Network policies

The chart ships one ingress policy per component it installs, each admitting
only the ports that pod answers on: 9443, 8081 and 8080 for the operator pod,
8443 for the router plus, on a baked node, the ACME HTTP-01 port `8080` and
the PROXY protocol ports `8444` and `8081`, and
nothing at all for attestation-api and volumed, which serve their APIs
on node-local sockets. None of them carries a `from`, so each
narrows which port answers, not who may connect: the router is public and the
API server's address is not nameable. They are ingress-only — outward reach is
the node's packet ruleset — and additive, so another port is your own
NetworkPolicy.

## Install a build that is not a release

A build that is not a release renders a chart directory and takes the component
image digests from a `-f` file, beside the mesh file every install takes:

```sh
c8s install --platform aks-snp --chart charts/cloud \
  -f images.yaml -f values.yaml \
  --ta-address 10.0.0.9:8443 --ta-pin ta-pin.json \
  --operator-keys operator.pub
```

`images.yaml` names one digest per component the install deploys. With
`--volumes`, `volumed.image.digest` too:

```yaml
image:
  digest: sha256:<c8s-operator digest>
attestationApi:
  image:
    digest: sha256:<attestation-api digest>
armtlsMesh:
  image:
    digest: sha256:<armtls-mesh digest>
nriImagePolicy:
  image:
    digest: sha256:<nri-image-policy digest>
```

Each is the digest the registry serves for that build's tag, and a `main` build
publishes its 7-character commit SHA:
`crane digest ghcr.io/confidential-dot-ai/c8s-operator:<SHA7>`. The
attestation-api image releases on its own cadence: copy its digest from the
chart's component table (`charts/lib/files/components.yaml`, `pinnedDigest`).

The chart writes an allowlist entry for each component named by a digest. A
component named by a tag has no entry, so the admission plugin denies its
containers once it enforces. `nriImagePolicy.image` must be a digest whatever
the rest are: its entry pins the installer's argv, and the render fails on a
tag.

## Rendering the chart

Rendering shows what a release contains. This example renders an AKS SNP
release by image tags. The installer's image needs a digest, here a
placeholder, and the mesh policy the cluster's DNS resolver and CIDRs.

```sh
helm template c8s charts/cloud \
  --namespace c8s-system --kube-version 1.31.0 \
  -f charts/cloud/values-aks-snp.yaml \
  --set ta.address=10.0.0.9:8443 \
  --set-file ta.measurementsConfig=ta-pin.json \
  --set image.tag=main \
  --set attestationApi.image.tag=main \
  --set armtlsMesh.image.tag=main \
  --set nriImagePolicy.image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  --set nriImagePolicy.mesh.resolver=10.96.0.10 \
  --set 'nriImagePolicy.mesh.clusterRanges={10.244.0.0/16,10.96.0.0/12}'
```

The address is this cluster's TA and `ta-pin.json` the document
`c8s ta config new` wrote beside its configuration.
