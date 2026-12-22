# armTLS

A peer is admitted on hardware evidence of what it booted: at each handshake on
the evidence path, at issuance on the chain path, never on a name.

Guarantee:
[Identity comes from hardware evidence](guarantees.md#identity-comes-from-hardware-evidence),
[Data stays in the TEE](guarantees.md#data-stays-in-the-tee).

armTLS is the mutual TLS C8s components authenticate each other with. A peer's
certificate carries hardware attestation evidence: a report a CPU key signs over
what the guest booted. Terms left undefined here are in
[glossary.md](glossary.md). Every connection runs one of two paths, never both:
the **evidence path**, where the peer presents a self-issued certificate with
its evidence embedded, and the **chain path**, where it presents a leaf signed
by the mesh CA.

The evidence path carries the API of the Trust Authority (TA) and the
endpoint of each node's admission inventory, the node service that records which
containers were admitted in which pod sandbox. A verifier there re-checks the
peer's evidence against its own measurement pins on every connection. It refuses
a CA-issued certificate, so a CA signature can never stand in for a measurement.

The chain path carries traffic between member pods — pods the node treats as
inside the mesh: injected, gated, and packet-captured — through their mesh
endpoints. It admits a peer on the mesh CA's signature alone and never falls
back to embedded evidence, so a peer it admits proved its measurement **at
issuance**, not at handshake.

## The attestation extension

A TEE can ask its hardware for an attestation report: a structure signed by a
CPU key, carrying the guest's launch measurement and 64 bytes of caller-chosen
REPORTDATA. C8s generates an ECDSA P-256 key in process memory and puts
`SHA-384(PKIX-DER(pubkey) ‖ challenge)` there — the challenge slot is empty
unless an issuance supplies one — so the report states with the silicon vendor's
authority that this measured guest holds this key.

That report rides a non-critical X.509 extension, so a certificate carries
evidence for the key it certifies. Which certificate carries which extension,
and the bytes of each, is
[certificate-extensions.md](certificate-extensions.md).

What the extension proves depends on when its evidence was made. Evidence
embedded in a certificate commits to that key alone, so possession of the key in
the handshake and the certificate's validity window are the freshness bound
there. A challenge binds only the evidence an issuance request carries, which no
certificate embeds, so a leaf proves measurement at issuance. On TDX the
evidence also carries the allowlist policy digests the node extended into
RTMR[3] — on a Pod CVM, the image digests it admitted — for a verifier to replay
([measurements.md](measurements.md#policy-history)); weighing those policies is
an external verifier's job
([allowlist-and-capabilities.md](allowlist-and-capabilities.md#measured-policy-history)).

TA-issued leaves can carry a sandbox identity from either a node inventory
token or the [Pod CVM issuance profile](#pod-cvm-issuance). A Pod identity
does not grant node-inventory or secret-release authority.

## The handshake and pin checks

Both sides of a connection run the same checks in their role. The verifier
derives the REPORTDATA it expects from the peer certificate's public key and
posts the evidence and that expectation to `/verify` on its own attestation-api,
the service that checks hardware evidence for the component next to it. That
answers whether the hardware signature chain is valid, the REPORTDATA matches,
the debug and TCB policy hold, and whether the launch measurement it reports is
one of the verifier's pins. Verification is never in-process, and the answer is
unsigned, so every deployment points at the node's own attestation-api — the
node-local Unix socket, or the node address where no socket is served.

In-cluster armTLS refuses a pin set that names no guest — no launch measurement
and no image pin — before any request is made, because any genuine TEE would
pass it, including one the host runs itself. An outside verifier is the other
context: `c8s verify` without `--measurements` proceeds and prints an UNSAFE
warning instead ([verify.md](verify.md)). On TDX the launch measurement is the
MRTD, which covers the firmware alone, so pins identify guest code only with two
of the guest's runtime measurement registers pinned too: RTMR[1], holding the
kernel, and RTMR[2], holding the command line that carries the dm-verity root
hash. A measurement covers boot state, so runtime compromise inside a measured
node is out of scope.

A client checks its peer when a connection is made, and a connection it keeps
is not checked again. `get-cert`, the allowlist proxy, the router, the secrets
sidecars, the Pod CVM secrets broker and the Trust Authority calling a node's
inventory read their pins before every request (`armtls.RetiringTransport`). While the pins read the same, requests
share one connection pool; every change starts a new pool, also a change back
to an earlier set, so a request runs only on a connection checked against the
pins in force when it started. A request whose pins cannot be read is not
sent. The node's allowlist pull reads its pins when its
client is built; a node following a replica set's chain builds it a new
transport when the chain's pins change.

A failed check maps to a typed sentinel (`pkg/armtls/errors.go`):
`ErrSignatureInvalid` (hardware chain), `ErrKeyBinding` (REPORTDATA mismatch —
the key was not generated in that TEE) and `ErrPolicyViolation` (a pin not met).
An attestation-api refusal of the evidence (a 400, 415 or 422 in its JSON
envelope) maps to `ErrInvalidReport` and is terminal, as does an unset
attestation-api URL; every other status, a non-JSON body and transport errors
stay unwrapped, as retryable or as a verifier deployment fault.

An armTLS client or server with a certificate provider schedules rotation
halfway through the shorter of the provider's TTL and the leaf's remaining
validity on the local clock. Its rotation worker wakes at that deadline even
when the service receives no handshakes. Installing a certificate from a new
provider reschedules the worker. When that provider renews with the same expiry,
the worker waits at least five seconds before its next scheduled attempt.

## TA issuance

The TA is the only component that signs leaves. Its mesh CA is a P-384 key
generated in process memory at startup, CN `c8s Mesh CA`, valid for a year and
renewed past half of that under the same key. The key is never a Kubernetes
Secret and never on disk, so a TA restart mints a fresh CA and every workload
re-bootstraps ([operator.md](operator.md)).

Issuance is challenge, attest, certify. The requester asks the TA for a challenge
(32 bytes, single-use, TTL-bound), generates a key and a CSR, asks its
attestation-api for evidence over `SHA-384(CSR pubkey ‖ challenge)`, and posts
the challenge, that evidence, the CSR and any sandbox token — the inventory's
signed statement of which pod sandbox the requester is in — to `/attest`. The TA
verifies the sandbox token, then the evidence through its own attestation-api,
enforces its measurement and register pins, checks the CSR's SAN and CN policy,
asks the pod's inventory what it is running, and returns the leaf plus the CA
bundle. The challenge is the freshness proof: the REPORTDATA commits to it, so
recorded evidence cannot be replayed into an issuance. Leaves are capped at 24
hours, a leaf carrying a matched workload at 6.

The leaf's name follows from what the request carries. A CSR with DNS or IP SANs
keeps its own common name, as does a CSR carrying only a common name and no
sandbox token. For `get-cert --no-san`, whose CSR must carry no common name, the TA
sets the common name to the lowercase hex SHA-256 of the verified sandbox ID. A
request with none of those names is refused `403 csr_denied`, and so is a
`--no-san` CSR that carries one. Names authorize nothing here: the mesh matches
on the signed extensions below.

A DNS SAN on a mesh leaf is a routing label, not an identity. The TA checks a
CSR's DNS SANs only against the TA configuration's leaf DNS rules
(`leafDNSNames`, `leafDNSPatterns`), the same for every requester, and the
webhook checks `confidential.ai/c8s-san` only for syntax. Any member pod on a
node can therefore carry any name those rules admit: any
`<service>.<namespace>.svc`, whatever its own namespace, and any name an
operator adds. A Pod CVM CSR carries no SAN. Never authenticate a peer by
verifying its hostname against the mesh CA. Mesh endpoints and the router do
not: they authenticate a leaf by its chain and signed extensions, and the router
refuses an address backend that chains to the mesh CA. To learn which workload
a peer is, read its [matched-workload stamp](#matched-workload): the workload
name, and the allowlist digest of the policy that matched it, which must be one
you trust.
A mesh endpoint checks an outbound peer's workload only when its pod opts in
([The mesh endpoint profile](#the-mesh-endpoint-profile)); otherwise, and on
every inbound connection, a mesh connection proves membership, not workload.

`GET /ca` is unauthenticated. Consumers seed trust from the authenticated
issuance response and afterwards accept only a bundle already trusted, a
certificate renewed under a trusted CA's own key, or a CA certificate signed by
one they already trust, so a tampered read injects no root.

### Clock synchronization

The TA stamps a leaf's `notBefore` and `notAfter` from its own clock. get-cert,
the mesh sidecar and every mesh peer judge the leaf by their node's clock, and
on this path they allow no skew on either end. So skew hurts in both
directions:

- TA behind the node by S: every leaf has S less life on every node. get-cert
  renews at half of what is left, so a leaf of lifetime T fails once S nears
  T − 3L, where L is the issuance round trip: the leaf expires before its
  replacement arrives. A 6-hour leaf does not notice seconds; a short router
  leaf does.
- TA ahead of the node by more than the round trip, about a second: each new
  leaf is not yet valid when it arrives, so get-cert refuses to publish it and
  peers refuse it. That stops issuance for every pod, not just routers.

The TA image therefore runs chrony with NTS against three pinned servers
(`images/ta-guest/ta/mkosi.extra/etc/chrony/chrony.conf`) and takes no server
from DHCP. chrony steps the clock only in its first three updates after boot,
to correct the clock the host set, and afterwards only slews it, at most
500 ppm. The TA does not wait for sync; chrony corrects the boot clock within
seconds. NTS keeps the network from steering the clock. The host still sets the
boot clock and can block sync: time checks in the TA VM do not defend against
the host.

get-cert measures the skew on each issuance. The TA stamps `notBefore` after
the request leaves (t0) and before the response arrives (t1), at one-second
resolution, so the TA's clock minus the node's lies in
[`notBefore` − t1, `notBefore` + 1 s − t0]. get-cert warns once when that range
lies wholly outside ±2 s, and logs again when it no longer does. The same t0
starts the generation's issuance deadline (below). When it withdraws a
generation it logs the expiry and the local time.

## get-cert and the mesh endpoint

A member pod gets two injected containers for this: get-cert (the `c8s-cert`
native sidecar, with a `c8s-cert-wait` init container gating the pod's own
containers on the first certificate) and the mesh endpoint (`c8s-mesh`).
get-cert publishes the pod's leaf, key and CA set as one generation on a
memory-backed volume at `/etc/c8s/certs`, renewing at the earlier of
`--renew-interval` and half the generation's remaining lifetime — its leaf's or
its CA's, whichever expires first. A one-minute router leaf arriving with four
seconds of local validity left is due for renewal within two seconds. A failed
request backs off. A replacement with the same expiry also keeps a retry delay
so that a CA nearing expiry cannot drive ever more frequent requests. The mesh
withdraws unusable credentials at expiry. A generation also ends at the
lifetime its leaf states, counted on the pod's monotonic clock from just before
the request, so a wall clock set back does not extend it; a restarted get-cert
has lost that reading and goes by NotAfter. get-cert withdraws a generation the
TA refuses to renew because the node or Pod image it measured is no longer
admitted (403 `measurement_denied`); any other failure keeps it and retries.

Between renewals `--ca-watch-interval` polls
the TA, so a renewed mesh CA or a stale stamped policy snapshot is picked up early.
The endpoint carries the pod's captured TCP over armTLS, on ports 15001
outbound, 15006 inbound and 15021 for probes.

A member pod's application TCP is redirected into those listeners in both
directions, so it crosses the pod boundary over armTLS. The node's packet rules
deny everything else in both directions and leave four kinds of traffic
uncaptured:

- **Resolver queries**: to the single address trusted policy names, on port 53.
- **Probes**: the ones the mesh endpoint forwards to the pod's own address on
  port 15021.
- **Platform-role sockets**: the credential clients that reach the TA, the
  endpoint itself, and, in the router's pod, the route authority
  (`ta-attest`), which authenticates each backend itself
  ([operator.md](operator.md#pattern-rules)).
- **Declared egress**: what the pod's workload entry declares, once the pod
  matches that entry ([allowlist-entries.md](allowlist-entries.md)).

Loopback stays reachable.

### The mesh endpoint profile

A workload can opt in to restrict its captured outbound peers by setting
`C8S_MESH_PEER_WORKLOADS` to comma-separated allowlist entry names, at most 32,
for example `worker-a,worker-b`. Unset keeps the mesh-membership check alone.

The restriction holds only when the calling container's own declaration in its
allowlist entry pins the variable with `exact`. An entry that leaves it
unpinned, pins it with `present: true` only, or pins it only on another
container or an init container gives no guarantee: the operator writes the pod
spec, so it can drop the variable or list any names, and the pod still matches
its entry.

The injector copies the value to the pod's single mesh endpoint, so every
workload container that declares the variable must declare the same value. The
restriction covers the captured outbound traffic of every container in the pod,
including containers that do not declare the variable. The measured node binds
the endpoint's final environment to the application's: before the application
starts, on endpoint replacement, and during recovery. Removing the injected
value does not remove the application's requirement. The node refuses:

- an application start when it holds no mesh-gate state for a pod whose
  application requires peers;
- a container whose value is malformed, duplicated, or differs from the
  endpoint's;
- a non-empty value behind an endpoint that no allowlist declaration naming the
  variable admits, as this release's seed does, and that, on a Pod CVM, the
  image's measured base does not grant the mesh role. An earlier release's
  endpoint ignores the variable, and neither its seed nor its component set
  names it, so it cannot serve such a pod during an upgrade;
- the recovery of a running sandbox holding such a container, for the sandbox's
  life.

With the variable set, the endpoint checks each outbound peer after normal mesh
authentication and before it forwards any application byte. Both leaves must
carry a matched-workload stamp, so each listed workload must be one whose pods
match exactly one allowlist entry; a peer on an unnamed membership leaf is
always refused. A pod that never matched uniquely, or that ever ran a foreign
container, stays unnamed for its life ([Matched workload](#matched-workload)),
so callers listing it are refused until it is replaced. To diagnose a refusal,
check the peer's leaf for the matched-workload stamp. The peer's stamped name must be listed, and its allowlist
digest must equal the digest on the endpoint's own leaf. A refused connection
is closed and logged as `refusing a mesh peer` with the reason.

Digest equality has two effects after any allowlist write. Once either leaf is
issued under the new allowlist, the caller refuses the peer until the other
leaf renews too, even when the write left the listed entries unchanged. While
both leaves still carry the earlier digest, the caller accepts a peer whose
entry the write removed or redefined. Each pod's credential client polls the TA
every `--ca-watch-interval` (default one minute) and renews within half that
interval of seeing a new allowlist, so both windows normally close within 90
seconds of the write. If a side's policy check or renewal keeps failing, the
window lasts until that side's next successful renewal, and at most the
lifetime of its named leaf (6 hours by default).

This is destination authorization, not request routing. Its limits:

- The list applies to the whole pod, not to a destination: any listed workload
  is accepted for any captured connection.
- The peer's port is not bound.
- Declared exits bypass the mesh, so do not declare an exit to a destination
  this check must protect.
- The check applies to new connections; existing streams survive a policy
  update.

A mesh endpoint presents its pod's TA-issued leaf and authenticates peers on
the chain path alone. It accepts a peer only when the leaf chains to the mesh CA
it holds at the current time, permits the purpose the peer's role needs
(`serverAuth` for a server, `clientAuth` for a client), carries an ECDSA P-256
or P-384 key, and carries exactly one well-formed sandbox-ID extension. Both
roles require the ALPN protocol `c8s-mesh/1`, so no application byte moves on a
peer that does not speak it. Either role may also decide on the identity the
chain path read: the router's route authority, which holds the cluster's
operator-signed route manifest, requires a route's backend to be the workload
that manifest names, stamped under the allowlist digest on the router's own
leaf, or by name alone while that leaf carries no stamp
([operator.md](operator.md#route-manifest)), and for a pattern rule also
carrying the agent's client document digest
([operator.md](operator.md#pattern-rules)).

### No session resumption

Every armTLS configuration disables session tickets and sets no client session
cache: a resumed handshake would skip the callback where armTLS checks chain and
evidence.

### Pod CVM issuance

A `role: pod` guest runs the same mesh endpoint, with credentials supplied by
its measured admission plugin instead of a container credential client and node
inventory callback. The guest authenticates the TA against the TA pins its signed
launch document carries, then sends an empty-subject CSR, a fresh
challenge, evidence and canonical `pod_claims` to `POST /attest`. The claims
bind the boot identity, the assigned and runtime Pod UIDs, the sandbox ID, a
revision, the complete ordered image measurement list and every retained
admission, completed containers included: its image digest, effective argv,
environment commitment, mounts with their named volumes, the platform role the
guest's measured base binds to it, and `spec_digest`, a domain-separated
SHA-256 over the argv, environment commitment and mounts that the TA recomputes.
When the Pod has a client document, the claims also carry its SHA-256 as
`client_document_digest`. `pkg/workloadclaims` owns their encoding. The report
data is:

```text
SHA384("c8s-pod-attestation/v1\0" || SHA384(SPKI DER) || challenge || SHA384(claims))
```

the TA verifies that binding and replays the whole measurement list against its
separate Pod image policy. Every measured digest must be admitted by an entry in
force, and the roles the guest's measured base bound decide the Pod's component
sets, exactly as a node sandbox's inventory answer is judged above — mixing
refused, the leaf bounded by the admission. When the Pod's whole observation
set, without the platform's mesh endpoint, matches exactly one allowlist entry
of the same policy snapshot,
the leaf carries the matched-workload stamp, as a node workload's does, under
the named-leaf lifetime cap. Otherwise it is the unnamed membership leaf: no
match, more than one match, or an image no single entry lists. Neither a
status quote nor a node inventory token substitutes for this profile.

Measured Pod launch keys remain separate from node and operator authority. In
an HA cluster, that boundary also applies to signed node-image replacements.
A replacement sharing a Pod launch key makes the entire node set untrusted
until a disjoint replacement arrives; it is never filtered or combined with
earlier pins. Pod issuance continues to use its separate measured policy.

The guest publishes complete credential generations to a verified RAM-backed
volume only the endpoint mounts, read-only. Publication rechecks the retained
revision, sandbox and packet protection. The revision moves when the history
gains an admission, the applied policy changes or the sandbox's identity ends.
Stopping or removing a container does not change it or restart issuance. Renewal
uses fresh evidence and the current policy. The guest holds complete history,
boot and sandbox identity and applied policy only in the plugin process: a
plugin restart within the boot ends the Pod identity instead of reconstructing
them, and no start permission survives it.
Policy changes invalidate issuance responses obtained under an earlier revision.

Losing retained history or protection ends issuance and removes the published
credentials. A copied leaf stays usable until expiry, and an abrupt process
failure cannot guarantee immediate local removal.

These are ordinary mesh leaves: a relying party sees neither the claims nor the
profile, and a named leaf records authorization at issuance, not current
liveness or exclusive assignment. The profile creates no node inventory binding
and does not enable secret release. Setup is in
[operator.md](operator.md#pod-cvm).

A standalone pod CVM captures only its signed IPv4 TCP peer tuples: the pod
network namespace's packet rules, which the guest installs from outside it and
no container can change (every container lacks `NET_ADMIN`), send the pod's TCP
to a tuple through the endpoint, and the endpoint dials the peer itself, as a
member pod's does. The endpoint refuses a peer on a mesh control port before
any handshake, and the pod CVM provider publishes no endpoint on one. Other
IPv4 TCP/UDP traffic, DNS to the guest's upstream resolvers included, leaves
with the CVM's source address. Pod and
guest rules exclude IPv4 link-local and block container-initiated access to
guest-local services, the endpoint's included. An entry's declared exits grant nothing in a pod CVM,
whose egress needs none.

## Sandbox identity

Hardware attestation binds a key to a guest, and the guest here is the whole
node: every pod shares one launch measurement. A TA-issued leaf narrows that to
one pod run, naming the CRI pod sandbox it was issued to under OID
`1.3.6.1.4.1.66378.1.4`.

The arbiter is that inventory: the part of the admission plugin
(`nri-image-policy`) that recorded which containers were admitted where. It
serves two disjoint surfaces, so what mints identity cannot enumerate sandboxes
and what enumerates cannot mint:

| Surface | Route | Listener | Caller bound by |
|---|---|---|---|
| tokens | `POST /sandbox` | node-local Unix socket | kernel peer credentials |
| containers version | `GET /sandbox/containers` | node-local Unix socket | kernel peer credentials; the caller's own sandbox only, served without a token signer |
| identity, digests | `GET /identity`, `GET /digests/{id}` | port 1019, armTLS | the client leaf's measurement |

Port 1019 is compiled in, not configured, and privileged. Answering on it at the
node's address needs host networking or a host port, and the chart's
`<release>-deny-host-namespaces` policy withholds both from tenant pods — that,
not
measurement, separates the inventory from any other pod on the node.

get-cert asks the inventory for a sandbox token, which binds the sandbox ID, a
digest of the requester's key, the TA challenge for this issuance, and the IP
of the node serving port 1019. Nothing get-cert sends names its pod, and it
reports no images of its own. The token carries no credential for its signing
key: the TA resolves that key by dialing `/identity` at the named address, which
must be a routable unicast IP literal inside the operator's node bound (the TA
configuration's `nodeCIDRs`; an empty bound refuses every token). The TA then
verifies the token and asks `/digests/{id}`, where every image reported must be
in the allowlist — the operator policy of workload
entries the TA serves and every node enforces — and an empty answer is refused.
An entry of a component set in force admits an image as a workload entry does,
so a sidecar the cluster's release declares needs no workload entry
([allowlist-entries.md](allowlist-entries.md#component-sets)). The deadline
alone ends that admission: the same inventory answer passes the gate before the
deadline and fails after it, with no write in between.

The containers the inventory reports with a c8s component role decide which
sets the pod is on: the sets in force that admit every one of them. A pod whose
component containers share no such set — two sets, or one set beside a
container only a node's measured base admits — is refused a certificate, a
secret and a volume key. A pod no set admits a component container of is judged
by the workloads section alone, as a pod from before sets is. Any container the
inventory reports, with a role or without, whose launch only ended sets declare
is refused, though a set in force or the workloads section lists its image. The
TA judges this from the document alone, so it refuses such a container even
where a node's measured base admits it and the node runs it on.

A leaf expires with the admission its images passed the gate on. For an image
the workloads section does not list, that is the last in-force set listing it,
and the earliest of those ends bounds the leaf: the pod renews under the set
that replaces them or loses its identity. The leaf ends at the earliest of that
admission end, the latest deadline among the sets the pod is on, and, for each
container, the latest deadline among the sets admitting its launch; a current
set lifts its bound. That cap keeps the leaf from
outliving the sets; once they have ended, the rules above refuse the pod.

Issuance gates on membership, not on a whole workload entry
([allowlist-and-capabilities.md](allowlist-and-capabilities.md) owns that rule),
so a sandbox ID says *this key belongs to pod X*, not *pod X runs exactly
workload Y*. A request with no token gets a leaf with no sandbox ID;
[getcert-workload-binding.md](getcert-workload-binding.md) walks the binding.

The ID rides the leaf's signed area and is in no hardware report, so the mesh CA
signature authenticates it. No TLS path pins it — the mesh endpoint only
requires it to be well-formed — and on a self-issued certificate it is
peer-chosen and means nothing, which is why `c8s verify --sandbox-id` requires
`--mesh-ca`. The residual trust is a node: anything that can bind port 1019
there can sign for any sandbox that node admitted.

## Matched workload

A leaf additionally names the single workload entry the pod's attested container
inventory matched, when exactly one matches, under `1.3.6.1.4.1.66378.1.5`. The
stamp carries the entry name (at most 63 bytes, in the grammar that
`confidential.ai/cw` and a workload entry also use), the allowlist version, and
the allowlist digest: the SHA-256 of that policy's canonical bytes. Parsing is
strict, so damage never reads as absence.

The TA decides once per issuance, from one inventory answer and one immutable
policy snapshot: it runs the membership gate above, cross-checks the answer's
two views, drops a container by the platform role the node's base allowlist
binds to its launch, and matches the rest. A unique match stamps that name with
the snapshot's version and digest; anything else — a malformed answer, no match
mid-lifecycle, an ambiguous match — issues the unnamed, membership-only leaf,
since an incomplete pod still needs a certificate. The digest pins which policy
decided the match, so a client holding the same bytes detects skew. The router
keeps a route's backend inside its own allowlist by requiring the entry the
backend's stamp names to be the same in both stamps' documents, checking the name alone while its own leaf carries no
stamp and refusing every workload dial with 502 while its own stamp does not
parse ([operator.md](operator.md#route-manifest)). A sandbox whose inventory
reports a `router`-role container gets a leaf of `--router-cert-ttl` (1 min),
shorter than the delay before an allowlist write takes effect on nodes
([allowlist-and-capabilities.md](allowlist-and-capabilities.md#refresh-and-anti-rollback)).

A sandbox goes from unnamed to named at the first renewal after its pod is
complete. There is no third state, and losing the match costs the pod its name
at the next issuance, not its containers: the inventory's record is never
pruned, so a pod that ever ran a foreign container issues unnamed from then on,
and the 6-hour cap bounds how long the last named leaf outlives its match.
Revoking a workload entry is a separate mechanism
([allowlist-and-capabilities.md](allowlist-and-capabilities.md)). get-cert polls
faster while its leaf is unnamed, from 2s doubling toward
`--unnamed-renew-interval`, and after 10 unnamed renewals toward 1 minute or
that flag, whichever is larger. On a node it also reads the inventory's version
of its sandbox's containers every 2s while unnamed (`GET /sandbox/containers`
on the token socket, answering for the caller's own sandbox) and renews at once
when another container is admitted, so a main container that starts late names
the pod within seconds; a leaf stamped with any name other than
`--expected-workload` stays on that fast poll instead of settling, which is why
the flag exists. The webhook sets it to the value of `confidential.ai/cw` on a
pod carrying that annotation, and get-cert records it in the credential volume
(`expected-workload`). The pod's mesh endpoint then reports the pod unready
until the published leaf names that workload, since the router refuses a
backend whose leaf does not; a pod without the annotation may stay unnamed and
Ready.

The stamp has the sandbox ID's posture: CA-vouched, enforceable only where a
chain was verified, so `c8s verify --workload` and `--allowlist` require
`--mesh-ca` too, and a compromised mesh CA can mint any name.
