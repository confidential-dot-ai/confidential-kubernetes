# Conformance harness

The executable half of an external conformance suite: Gherkin scenarios,
maintained outside this repo, are run against a live c8s cluster by the step
definitions in [`steps/`](steps), which observe the cluster through the
backends in [`backends/`](backends). The scenarios and their judge are not
here; this directory holds what has to move with c8s.

## Step definitions

[`steps/`](steps) is its own Go module in `go.work`. Each Gherkin sentence
maps to one function; a step calls backend functions, `kubectl`, and the `c8s`
CLI, never c8s packages, so the suite stays a black-box check of the running
cluster. The one library the steps share with c8s is `attestation-go`, for
the wire format of the evidence a certificate carries, which is not c8s's to
change. A new sentence is a new step here; a scenario reusing existing
sentences needs no change in this repo.

`TestFeatures` is the entry point. It runs only when the runner sets:

| Variable | Meaning |
|---|---|
| `CONFORMANCE_FEATURES` | the directory of `.feature` files to run |
| `CONFORMANCE_BACKEND` | the backend, `kind` or `remote` |

godog's own flags are bound under `--godog.`: `--godog.format=cucumber:report.json`
writes the report the runner records, `--godog.tags=@area:enforcement` selects.

## Probes the steps exec

Where a scenario needs the cluster to see a request no well-behaved client
sends, the steps exec a probe built into the `c8s` binary that is already in
the pod. `c8s secret-probe` (`internal/cmds/secretprobe`) is hidden from
`c8s --help` because it is a test instrument, not a client for applications:
run with `kubectl exec -c c8s-cert <pod> -- /c8s secret-probe --ta-url URL
--attestation-api-url URL --cert FILE --key FILE <action>` inside the injected
certificate sidecar, it performs one workload secret request with every input
under the caller's control. It verifies the Trust Authority (TA) as the sidecars do, through
armTLS against the node's TA pins where the enforcer mounts them, otherwise
the pins it is given; the steps give it the attestation API and any pins the
webhook gave that container. `challenge` fetches a fresh TA challenge and prints it base64;
`token` redeems a sandbox token for the pod's sandbox from the node's
inventory socket, bound to the leaf's key and to a given challenge, and prints
the JSON the Authorization header carries; `request <GET|POST> <path>` sends the
request with `<path>` verbatim, a fresh or given challenge or none, and a fresh
or given token or none, then prints one line with the HTTP status (`000`
when nothing answered, a TA that issued no challenge included) and the
challenge and token it sent, base64 or `-` for a header it omitted, and the
body after it, exactly as received. It exits 0 whenever an answer was printed
and 2 when it could not ask, so a scenario about a missing or replayed
challenge, another pod's token, or a non-canonical path reads the TA's
verdict rather than a sidecar's refusal to send it, and "that request's"
challenge is known without a separate fetch. `c8s secret-probe --help` has
the flags.

An instrument that must run inside a container c8s owns (the certificate
sidecar's image is the c8s image, with nothing else in it) is a hidden `c8s`
subcommand; one that is a peer in a pod of its own is an image under
[`tools/`](tools).

Where a backend cannot exec into a pod whose argv and mounts a scenario pins,
it reads the pod's files from the pod's log instead. The reporter image
([`images/reporter`](images/reporter)) is `image_ref`'s model-server with the
reporter as its `sleep`: it sleeps as asked and, while it does, prints each
file of the certificate volume but the key, of the secret client's output
directory and of the discovery volume the remote backend mounts, as
`c8s-report file <path> <base64>` when it appears or changes, and the secret
client's output directory's filesystem type, as `c8s-report fstype <dir> <type>`.
The tenant-app image ([`images/tenant-app`](images/tenant-app)) is Alpine's
python with the programs the steps run in a tenant pod on its `PATH`: the
hello API, the echo API a workload backend serves, and a UDP listener and
sender. The steps run them by name and pass no program as a string, so a
backend that can put no file in a pod runs them too. The collector image
([`images/collector`](images/collector)) is Alpine's python with
[`c8s-collect`](images/collector/c8s-collect), which the remote backend runs
in a pod of its own; no scenario names its digest. It takes an answer of up
to 8 MiB, keeps the first posted under an ID, lets it be read more than once,
and holds 4096 answers or 64 MiB, dropping the oldest first; an answer over
8 MiB comes back as a command that failed.
[`conformance-images.yml`](../../.github/workflows/conformance-images.yml)
builds the suite's images on dispatch; `CONFORMANCE_IMAGES` in
[`common.sh`](backends/common.sh) pins those every backend uses, and a
backend adds its own.

## Running

[`run.sh`](run.sh) is what the suite's judge runs as its test command. It sets
the backend up, runs `TestFeatures` with a Cucumber report, and tears the
backend down, reading:

| Variable | Meaning |
|---|---|
| `CONFORMANCE_BACKEND` | the backend, `kind` or `remote`, plus whatever it requires |
| `CONFORMANCE_FEATURES` | the directory of `.feature` files to run |
| `CONFORMANCE_REPORT` | where to write the Cucumber JSON report |
| `GODOG_TAGS` | optional tag expression, such as `@area:enforcement` |
| `CONFORMANCE_TIMEOUT` | optional limit of the scenarios' run, setup and teardown apart, in hours and minutes such as `5h`; `120m` when unset |

It exits with godog's status, so a failed step fails the command; undefined
and pending steps are the judge's backlog and do not. A failed step carries,
for each pod the scenario deployed, its containers' states and the logs of
its `c8s-mesh` endpoint and first container, since the scenario namespace is
deleted before the cluster's logs are collected.

## Backends

A backend answers a fixed set of questions about one running environment so
the steps need not know how it was built: which Kubernetes node stands behind
a scenario's "node one", which pullable reference and digest a scenario's
"nginx" means, what the TA serves, whether the admission plugin on a node is
registered and ready and how often it pulls, whether the node's base allowlist
names a digest, which containers a node's runtime holds for a digest, and a
Restricted-compatible pod manifest to deploy. It also acts for the operator:
when a scenario says the plugin has applied the served allowlist, the entries
it described are written through the backend's signed path, and they are
undone after the scenario. A write takes effect on nodes the TA's node delay
after it is written, so the steps then wait for the TA to serve nodes the
document the write left, and poll the allowlist version the plugin reports on
its health endpoint until it reaches the version nodes are served it at,
within the node delay and three pull intervals of the write; where the
backend cannot reach the plugin, or the plugin is meant to ignore what is
served, they wait the node delay and two intervals out instead. A step that
starts a plugin first waits for the write to take effect on nodes.

A backend also acts on the node and the TA where a scenario asks: it stops
and starts a node's plugin, makes the TA unreachable for the plugins' pulls
and undoes that, and restarts the TA. Each is undone after the scenario, and
a plugin is started again wherever the TA was restarted, since a plugin only
accepts the versions a restarted TA serves after a start of its own. The
mesh members a controller owns, such as the router, are recreated too, since
a member stays bound to the CA key of its first leaf. The same cleanup
recreates them after any plugin start: a plugin restart ends issuance for
every pod already running ([getcert-workload-binding](../../docs/getcert-workload-binding.md)),
so a member that ran through one gets no renewal. All of them are recreated,
whichever node's plugin started.

A scenario that starts a plugin therefore cannot count on the router for the
rest of its steps: the router runs on without renewal until its leaf lapses,
then stops answering. The members are recreated in the cleanup and not as the
plugin starts, because a member gets no leaf while a scenario still blocks
the TA, and a scenario about a restart has to observe the state the restart
left. A start the backend reports as failed counts as a start, since the
backend may have restarted the plugin before it gave up waiting for it.

Where a scenario is about the TA's own API, the backend sends the request as
the scenario says rather than through its signed path: a write with the
Authorization a caller holds, or none; a read naming a version; the write
token minted with the operator's key or with a key that is not an operator
key, and for a chosen lifetime. It also answers whether the TA holds an
operator key, whether its seed names a digest, and what argv an image starts
with.

For scenarios about issuance, the backend renders two more pods: one carrying
a workload ID, whose requester the webhook injects and which the steps watch
through the files of its certificate volume and its requester's log, and a
requester the steps drive themselves, a pod that relays HTTP from inside the
cluster to the one address an injected client dials: the TA is outside the
cluster, so every client of it has the same one. The
requester can also reach the
node's sandbox inventory and local attestation service over the socket
directory the admission plugin binds into it. It runs in the namespace the
mesh exempts where the backend has one (`exempt_namespace`), outside the
mesh, where the inventory signs no token for it; where the backend has none,
or once a scenario asks the inventory for a token, it runs in the scenario's
namespace as a mesh member, the inventory signs for its sandbox, and the
backend sends its TA requests from outside the pod (`ta_pod_request`),
since the node drops a member pod's own TCP to the TA. The backend also fetches
evidence over chosen report data, and says whether the TA checks its
signature: the steps edit its launch measurement into evidence that does not
verify, or, where the attestation is mocked, into evidence for another
launch digest. It reads the TA's flags, restarts it with IP SAN binding
changed, names a pod's runtime sandbox, and runs the operator's verifier as a
relying party on a saved leaf.

For scenarios about the TA itself, the backend reads its documents and its
serving certificate as any client would, says what it was started with,
restarts it with one parameter changed and restores it, stops the local
attestation service of its node and searches the cluster for private keys;
`common.sh` lists each function. The TA
runs outside the cluster, pinned to the configuration its launch binds it to,
so a parameter that configuration carries — the node pins it serves, its
operator key, the subnets it dials an inventory in — answers unsupported: a
TA restarted with one of those changed is a TA every client refuses.

For scenarios about secret release, the backend sends one request to the TA
as the scenario shaped it (`ta_request`: a method, a route, a body, an
Authorization and a client certificate, each only when given), which carries
the operator's secret writes under the write tokens `write_token` mints and a
self-signed requester's read. The workload requester is `c8s secret-probe`,
exec'd by the steps in the pod's certificate container (below); the secret
client's files are read through the pod's first container. Secret paths are
logical: a scenario's `/models/key` lives under a per-scenario prefix, since
the store has no delete and outlives the scenario. A pod carrying a workload
ID that a secrets scenario (one tagged `@area:secrets`) deploys renews its
leaf every two hours rather than the ten seconds an issuance scenario's pod
does, so the leaf it obtained stays the one it holds.

Route manifest scenarios write `PUT /routes` through `ta_request`, with an
`If-Match` header where the scenario names a route digest, and reach the
router through `router_request` with a `Host` header. Their hosts are logical:
`app` is a name under the scenario's namespace. A manifest the router is to
apply also routes a probe host named for its revision to a closed address
backend, and the steps wait until the probe answers 502, which no earlier
manifest gives it. The TA removes no manifest, so after the scenario the
steps write the one stored before it again, or an empty one, under a later
revision. A workload backend is a pod of `tenant-app` running
[`c8s-echo-api`](images/tenant-app/c8s-echo-api) in plaintext behind its mesh endpoint,
which holds the pod's leaf and terminates the router's armTLS: it answers
every request with the request target and headers it received. Where the
router answers that a backend is unavailable, the 502 is all the steps check:
the router logs no request host or error text, so its log cannot name the
reason. A failed step attaches that log (`router_logs`) for the backend
address and failure stage it does record.

A Trust Authority replica set takes an allowlist or route manifest write only
as a chain entry and answers one over its route 409, so the remote backend
reports such a write unsupported without sending it. There, a write a
scenario only builds on ("the operator has written", a manifest the router
applies, the restore after the scenario) goes through `allowlist_put` or
`routes_put` instead, and a scenario that asserts the answer to a write over
the route is skipped. `routes_put` keeps the collector's route and writes
nothing when the stored manifest cannot be read. The sentences about entries
("submits an entry") send one to the replica set at `POST /ha/entries`: the
operator's through `allowlist_put`, and one the c8s CLI would not sign (no
signature, another key, a captured signature, an old head, an invalid
payload) or an entry held already through `chain_entry`, which runs
[`tools/chain-entry`](tools/chain-entry). The tool checks locally that the
entry fails for the one fault the sentence names, so a refusal is that
fault's, except for what only the replica knows: a route manifest naming the
mesh CA, or a revision below the highest one the replica has served. Every
routes entry is one of those faults: a refused one is judged
against the manifest read just before it was sent. An entry a replica wrongly
took is undone like any write of the scenario. Elsewhere `chain_entry` is
unsupported and those scenarios skip.

The Pod CVM sentences drive the operator's provider against a cloud API the
backend scripts: `cloud_behaviour` sets how it answers, and `cloud_calls` and
`cloud_instances` are what the steps judge the provider by. The steps create
these pods themselves, without `pod_manifest`, which pins a pod to a node. On
kind the cloud API is [`test/mock-cloud`](../mock-cloud), which starts no VM,
so every scenario ends before a guest is verified: `pod_cvm_guest` is
unsupported there, and a scenario that needs a pod running in its pod CVM is
skipped. A scenario that needs a pod its guest was never sent asks
`pod_cvm_no_guest`, which only such a backend answers. A sentence that bounds
when the cloud API receives a call judges by the time `cloud_calls` gives for
it, on the assumption that the cloud API and the steps share a clock, as on
kind.

[`backends/common.sh`](backends/common.sh) states the interface: every
function, its arguments, what it prints, and when it answers *unsupported*:
exit status 77 (`UNSUPPORTED`), meaning "this environment cannot express
that", which the steps turn into a skip, never a pass. It also
implements the functions that are the same everywhere. A backend sources it,
sets `PLATFORM`, defines what differs, and ends with `dispatch "$@"`, which
rejects unknown names.

| Backend | Environment | Requires |
|---|---|---|
| [`kind.sh`](backends/kind.sh) | the kept kind cluster of [`test/integration/cluster/run.sh`](../integration/cluster/run.sh) (`C8S_IT_KEEP=1 C8S_IT_SETUP_ONLY=1`); its TA is two containers on the kind network, so the backend starts and stops it with `docker`; mocked attestation, node shell via `docker exec`; the mock signs nothing and verifies only at the mock, so `evidence_signed` answers no and `relying_party` unsupported; the Pod CVM provider runs against the harness's mock Cloud | `C8S_IT_WORKDIR` |
| [`remote.sh`](backends/remote.sh) | a cluster booted and attested on a real TEE, reached as its operator: no shell on a node or on the TA, and no pod exec, so commands reach a pod through an agent its manifest carries, and what needs a node answers unsupported. A TA replica set takes allowlist and route manifest writes as chain entries and answers the route's own with 409, so a scenario that sends one skips. A command's answer comes back through the container log. On a cluster whose API server reaches no kubelet the agent posts it over the mesh to a collector instead, a member pod the backend makes on the first such answer and removes at teardown ([`images/collector`](images/collector)), and the backend reads it through a route of the router with a token of the run, without verifying the router's leaf, as in its other reads of the router; each answer carries a hash keyed by a secret of its command, which reaches the pod through the Kubernetes API alone, and the backend refuses an answer without it. The log or the collector is chosen at each command, so after a kubelet outage a run may answer one through the log and skip a later one. The collector needs the router's address, so without `C8S_ROUTER_URL` or a router front door a read from a pod is unsupported there. It is unsupported there too for a pod of the reporter image, which carries the agent but no HTTP client to post with; a pod of another image with neither curl nor wget fails its read after 90s. It is unsupported on any cluster for a pod that carries no agent; a scenario skips at its first such read, after any allowlist write and node delay it made before | `KUBECONFIG`, `C8S_ALLOWLIST_URL`, `C8S_TA_URL`, `C8S_OPERATOR_KEY`, and `C8S_MEASUREMENTS_CONFIG` (the TA launch pin for a direct or port-forwarded TA, the router policy for a router front door) or, for a router only, `C8S_MEASUREMENTS`, as the scripts of [`test/e2e`](../e2e) read them; the `c8s` CLI of the cluster's release on `PATH`; `crane` for an image's entrypoint and environment; `C8S_ROUTER_URL` where the front door is the TA itself and the router answers elsewhere, and `C8S_NODE_MEASUREMENTS_CONFIG` for the node launch digests there: without them what asks the router or compares node digests is unsupported; `C8S_ALLOWLIST_NODE_DELAY` where the TA's launch sets one other than 90s; `C8S_TA_GUEST=release` where the TA runs the `ta-guest` image of the release this checkout is, so the flags it runs with are named from its unit and the CLI's defaults (unsupported otherwise); `SUITE_RESULTS`, the absolute path of a folder that lasts from setup to teardown, as it holds the list of entries setup wrote and teardown deletes (the temporary folder otherwise); when the front door is a router, `C8S_TA_PIN` for route reads and writes at the TA, including the collector's route even on a single TA; where the TA is a replica set, `C8S_TA_GENESIS`, its genesis hash, and the TA's own pin (`C8S_TA_PIN`, or `C8S_MEASUREMENTS_CONFIG` where the front door is the TA), since the harness writes the allowlist there as signed policy entries, and Go, for [`tools/allowlist-canonical`](tools/allowlist-canonical) and [`tools/chain-entry`](tools/chain-entry). Setup refuses a cluster whose allowlist already names the fixture image |

The backends source the kind harness's `lib.sh`, render pods with
`pod-fixture.py`, and name components (the NRI DaemonSet, its socket) that
change with c8s. The tools under [`tools/`](tools) are built into the suite's
images or by the backends, and may import c8s packages: they stand in for
peers the cluster does not have, not for the steps' judgement. A change to any of those updates the backend in
the same PR.
`shellcheck` runs over them and `run.sh` in the node-guest-image lint workflow.

## What is a coordinated change

The suite calls `run.sh` and the backends by name. Renaming a backend
function, changing its arguments or output, or changing the variables `run.sh`
and `TestFeatures` read is a coordinated change with the suite's judge
configuration. Adding a step or a backend function is not.

Nothing here runs a scenario in this repo's CI: `make test` compiles the steps
and `TestFeatures` skips. The suite's own CI runs the steps on kind.
