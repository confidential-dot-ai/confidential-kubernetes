# Trust Authority replica sets (stateless HA)

A Trust Authority can run as a fixed set of 1, 3 or 5 replicas. The replicas hold no state on disk.
The policy log is a signed hash chain kept in an untrusted store (the cluster's Kubernetes API, or an etcd).
The mesh CA key lives only in replica memory and moves replica to replica over attested TLS.

The store orders writes with one compare-and-swap. Signatures prove every entry.
Gossip between the replicas bounds staleness. No replica computes a value the others must agree with:
a replica only verifies, adopts and relays.

## Configuration

The Trust Authority launch file names the set:

```yaml
ha:
  endpoints: ["10.0.0.11:8443", "10.0.0.12:8443", "10.0.0.13:8443"]
```

`c8s ta config new --ha-endpoint <host:port> ...` writes it.
The order is the slot order. All replicas boot the same launch file, so they share one measurement.

The launch file's `nodes` is the initial authorization set and may be empty.
Every image it contains must bind a launch (`approver_key`, `launch_file` or `launch_file_digest`).
Signed `nodes` entries must be nonempty and every image must bind a launch.
A replica refuses to start on a launch file with an unbound entry, and `accept-node` refuses to extend such a set.

Replica flags (none of them is measured; a wrong value costs availability, not safety):

| flag | meaning |
|---|---|
| `--ha-self` | this replica's endpoint. Without it, the replica asks every endpoint for its status and takes the one that names its own member key |
| `--ha-store-etcd` / `--ha-runtime-dir` | an etcd client file, given directly or as `etcd.yaml` of the runtime disk. Without it, the store is the Kubernetes API of the cluster's control plane, reached with the credential `c8s ta ha store-credential` posts |
| `--ha-store-memory` | a single replica keeps the chain in its own memory |
| `--ha-gossip-interval` | T (default 2s) |
| `--ha-peer-timeout`, `--ha-store-timeout` | per-exchange and per-store-call timeouts |
| `--ha-chain-warn-entries`, `--ha-chain-warn-bytes` | the chain-size warning thresholds (an ERROR is logged at each multiple; v1 never prunes) |

The Kubernetes store is the control plane the workers join, outside every TEE, and it is trusted for nothing.
`c8s worker control-plane render` creates its account, `c8s-cds/cds-store`, which may get, create and update the ConfigMaps of `c8s-cds`.
`c8s worker control-plane credentials` also writes `c8s-cds-store.kubeconfig`, a token of that account, which `c8s ta ha store-credential --file` posts to the replicas.
Each replica must reach the API server it names.

The credential is not measured. A replica verifies every entry it reads and moves the head by compare-and-swap, so a wrong or leaked credential can cost the set its availability and cannot forge an entry. `store-credential` posts under an operator signature, replaces a credential a replica already holds, and stops at the first replica that refuses: run it again until every replica takes it. Posting a new credential changes what the replicas use; the old token stays valid until it is revoked in Kubernetes.

### Signed policy input from Kubernetes

With the Kubernetes chain store, generate the Trust Authority launch configuration with
`c8s ta config new --ha-input-configmap policy-input` alongside its required
inputs and `--ha-endpoint`. This writes the optional `ha.inputConfigMap` field;
an absent or empty field disables consumption. The verified launch file selects
the input, with no runtime override. Changing its name changes the launch-file
binding: regenerate the configuration and pin before launching the replacement.
Use a ConfigMap name outside the reserved `cds-<cluster>-` prefix. Etcd and memory
stores do not support this input: a replica configured with it on one of them
refuses to start.
Install the usual store credential and establish genesis first. The consumer
waits until the replica serves; replacing the credential updates its API client
and namespace for subsequent polls.

The ConfigMap must contain only `binaryData.entry`, holding one base64-encoded
native signed entry file, with no `data` fields. For example:

```sh
kubectl -n c8s-cds create configmap policy-input \
  --from-file=entry=policy.entry --dry-run=client -o json |
  jq '.binaryData.entry = (.data.entry | @base64) | del(.data)' > policy-input.json
```

This generates a local manifest; publish it through the system that manages the
input ConfigMap. The namespace must match the store credential. The decoded
file is limited to 1 MiB, including its encoding and whitespace. Trust Authority accepts only
non-genesis `policy` and `routes` entries through this input, using the same
validation, commit and confirmation path as `POST /ha/entries`.

Polling runs independently of gossip, every five seconds normally, with jittered
backoff up to one minute for unavailable or unconfirmed input. Reading the input
uses `--ha-store-timeout`; submission uses its own store and peer timeouts.
Unchanged confirmed or rejected artifacts are not submitted
again unless the verified head changes. Uncertain submissions retry the original
body and signature while that artifact remains published. Keep it published until
attested observation confirms acceptance. Replacing or deleting it ends its retries;
missing, deleted or invalid input never clears accepted policy.

Logs report the file digest, supplied entry identity, observed head and outcome.
An entry identity read from input is unverified until acceptance; logs do not
replace attested observation. The publisher needs write access only to this input
object, never to accepted chain objects. Trust Authority only reads the input and needs no
operator private key. Kubernetes synchronization does not establish Trust Authority acceptance
or application readiness.

### Starting without workers

Pass an explicit node document to `--node-pins`, even when no worker is admitted.
For SEV-SNP workers, save this as `empty-nodes.json`:

```json
{"schema_version":"1","tee":"sev-snp","measurements":[]}
```

Use `"tdx"` for TDX workers. This is the worker family; the Trust Authority VM may use a
different TEE. The empty form requires `--ha-endpoint`; a standalone Trust Authority
requires initial node pins.

1. Generate the Trust Authority configuration with `--node-pins empty-nodes.json` and one
   `--ha-endpoint`. Boot that measured Trust Authority with a reachable chain store; for a
   disposable bootstrap test, `--ha-store-memory` supplies the store.
2. Run `c8s ta ha genesis` with the generated `ta-pin.json`. Genesis establishes
   the chain and accepted Trust Authority build; it admits no workers.
3. Create the worker document with that Trust Authority pin and the genesis entry in
   `ta.chain`. Run [`c8s ta ha accept-node`](launch-configuration.md#admitting-a-worker-document)
   with the document and worker image measurements. The signed entry admits
   that image bound to the document's exact digest.
4. Launch the worker with that document. Until its admission commits, Trust Authority
   refuses its node certificate and attested inventory callbacks. Changing the
   document requires another admission.

## The chain

An entry is a signed body: `{v, cluster, seq, prev, type, payload}`, plus `manifest` on a policy entry of a chain with policy keys ([Policy keys](#policy-keys)).
- The body is signed with `operatorauth.SignDetached`.
- An entry's hash is `SHA-256("c8s-cds-chain-entry-v1\x00" || body)`, where `\x00` is one zero byte and `body` is the exact signed body. The signature is excluded.

Entry types:

| type | payload | signed by |
|---|---|---|
| `genesis` | endpoints, one member key per slot, operator keys, the mesh CA public key, the accepted builds | an operator key of the launch file |
| `policy` | a whole canonical allowlist | an operator key |
| `routes` | the route manifest in the router's envelope | an operator key |
| `accepted` | the whole set of accepted Trust Authority builds (pin + version); every pin binds the one launch file | an operator key |
| `operator-keys` | the new writer keys | a current operator key |
| `member` | slot → member key | a current member key (written by a giver at handoff) or an operator key |
| `nodes` | the whole set of node images the Trust Authority certifies (a measurements document); every entry binds a launch | an operator key |
| `secret` | a secret path and the hash of its sealed value, or none to delete it | an operator key |
| `policy-keys` | the new policy keys; only in a chain with policy keys | a current policy key |

In a chain with policy keys, policy entries and `member` entries have other signers: see [Policy keys](#policy-keys).

Notes on the rules:
- All accepted builds use the same TEE family and Trust Authority launch file. Each pin
  includes that family's required guest registers; TDX pins need RTMR[1] and
  RTMR[2] ([image pins](measurements.md)).
- Raising the build floor means writing an `accepted` set without the old builds. `c8s ta ha raise-floor` does that.
- Until the first `nodes` entry, a replica certifies the launch file's `nodes`. After one, `/attest`, the sandbox-digests callback and `/measurements` all follow the newest entry.
- A `nodes` entry replaces the whole set: removing an image means writing the set without it. The set must still name an image.
- A measured Pod launch key is no node or operator authority ([armTLS](armtls.md)). A `nodes` or `operator-keys` entry naming one is refused when submitted, and a replica whose chain's node images name one certifies no node.
- There is no log key. A head is vouched for by the replica that serves it over attested TLS.
- Gossip is signed with member keys.

The store holds:
- the head `{v, cluster, seq, hash}` at `cds-<cluster>-head` (ConfigMap) or `/cds/<cluster>/head` (etcd);
- each entry at `cds-<cluster>-e-<hash>` (immutable ConfigMap) or `/cds/<cluster>/entries/<hash>`.

A store keeps the first bytes written under an entry's hash. One ConfigMap
holds an entry of at most 1 MiB, less than the 2 MiB the chain allows one, and
an entry carries its signed body in base64: with the Kubernetes store a policy
entry takes an allowlist of about 750 KiB. A replica refuses a submitted
entry its store cannot hold with HTTP 422, and the chain is unchanged; a
genesis is not checked against the store, which a replica may not hold yet.

### Public chain and mesh CA evidence

The router serves its Trust Authority's mesh CA evidence with no
authentication, and its chain too when route publication is on
(`--publish-routes`; the worker chart and node image turn it on, the cloud
chart's `router.routePublication.enabled` defaults off) or the chain's genesis
names policy keys, whose clients verify from a [policy pin](#policy-keys) and
the chain alone. The chain names the allowlist, the route manifest, the node
pins, the replica endpoints and the paths and sealed-value hashes of operator
secrets, so publishing it makes all of them public.

- `GET /.well-known/c8s/log?from=N` answers one page of the chain from seq `N` on (`from` defaults to 0): at most 32 entries and 4 MiB of them, and at least one entry when the chain holds one at or after `N`. Its format is in [Log page](#log-page).
- `GET /.well-known/c8s/ca-evidence` answers the replica's `GET /ha/ca-evidence`: `{"cluster":"…","ca_cert":"<PEM>","genesis":"<hex>","head":{"seq":n,"hash":"<hex>"},"issued_at":<unix seconds>,"evidence":"<base64>"}`, its TEE evidence over `SHA-384("c8s-mesh-ca/v1" || 0x00 || u8(len(cluster)) || cluster || SHA-256(SPKI DER of ca_cert's key) || genesis || u64be(head seq) || head hash || u64be(issued_at))`. `ca_cert` is the one mesh CA certificate in force. A replica takes it again every 10 minutes and whenever its head moves, and answers 503 until it holds a chain.

The router's `ta-attest` sidecar serves a copy of both, refreshed from the
replica on a request at most every 5 seconds, so its clients' reads do not
reach the Trust Authority; it checks nothing, and serves the copy it holds
while the replica does not answer. Holding no copy, it answers 404 for a Trust
Authority that is not a replica set and 503 while the replica serves nothing
yet. To decide whether to serve the chain, it reads only whether the genesis
names policy keys.

A client verifies what the router serves under one of two trust roots, and the
chain's genesis decides which: `c8s verify --ta-images` with the operator keys
for a chain without policy keys
([Verify with nothing but the router's address](verify.md#verify-with-nothing-but-the-routers-address)),
and `c8s verify --policy-pin` for one with them
([Verify a cluster by its policy pin](verify.md#verify-a-cluster-by-its-policy-pin)).

#### Log page

A page of `GET /.well-known/c8s/log` has these members, in this order:

```json
{"v":1,"cluster":"CLUSTER","head":{"seq":12,"hash":"HEX"},"entries":[{"body":"BASE64","sig":"BASE64"}]}
```

- `v` is the page format version. A reader refuses any version but 1.
- `cluster` is the cluster the entries belong to. A reader requires it to equal the cluster of the entries it verified, and a pinned reader also the pin's.
- `head` is the head of the whole chain the router holds, its `seq` and the entry `hash` in hex. It is a hint: a reader's verified head is the last entry it verified.
- `entries` is always an array, `[]` on a page past the head. Each entry is its signed body and signature, both base64.

A reader requires every member, with names in exactly this case, and refuses any other member. It reads from `from=0`, or from the seq after the entries it holds, and stops at a page that adds no entry. The replica's own `GET /ha/chain` keeps its internal page, `{"entries":[...],"head":{"v":1,"cluster":"CLUSTER","seq":12,"hash":"HEX"}}`, whose `entries` is `null` past the head; the router re-envelopes it.

### Policy keys

A genesis may name `policy_keys`: a PEM bundle of one or more P-256 keys. It then also carries `evidence`, one `{slot, evidence}` item per member slot. The chain package checks only the shape of `evidence`; a replica verifies it before it starts ([Members and the CA key with policy keys](#members-and-the-ca-key-with-policy-keys)). A chain without `policy_keys` never gains them, and refuses `policy-keys` entries and `manifest` fields.

In a chain with policy keys the signers change:

| type | signed by |
|---|---|
| `policy`, `routes`, `accepted`, `nodes`, `policy-keys` (policy entries) | a current policy key, and no other key |
| `member` | a current member key, not an operator key |
| `genesis`, `operator-keys`, `secret` | an operator key, as in the table above |

Every image of a `nodes` entry embeds its `launch_file` and names no `launch_file_field`. A replica holds a node to such an image by the digest of that file, as if it named `launch_file_digest`, so a measuring worker's runtime extensions over the file's binding replay; `/measurements` serves the images in that form. In a chain without policy keys an embedded `launch_file` still admits no runtime extension.

Every policy entry carries `manifest`, the digests of the documents in force after it applies:

| member | value |
|---|---|
| `allowlist` | `sha256:<hex>` of the allowlist bytes exactly as the `policy` payload holds them, or `""` before the first `policy` entry |
| `routes` | `sha256:<hex>` of the route manifest bytes (the route digest), or `""` before the first `routes` entry |
| `nodes` | `sha256:<hex>` of the measurements document, or `""` before the first `nodes` entry |
| `accepted` | `<seq>:<hash>` of the entry that set the accepted builds: the genesis or an `accepted` entry. An `accepted` entry names itself with its seq and an all-zero hash, since its hash covers its manifest. |
| `policy_keys` | `sha256:<hex>` of the policy key set digest: `SHA-256("c8s-policy-key-set-v1\x00" \|\| F1 \|\| … \|\| Fn)`, each `Fi` the SHA-256 of one key's SubjectPublicKeyInfo DER, sorted, duplicates removed |

A replica of a chain with policy keys stamps every named leaf with its head ([head stamp](certificate-extensions.md#head-stamp-112)) and dates the leaf from a clock reading taken before its serving check. It serves nothing while `--router-cert-ttl` exceeds 1 minute (`cdschain.MaxRouterLeafSpan`), the longest router leaf a client of such a cluster accepts. Only the chain says whether it has policy keys, so a replica checks this when it adopts a state, not at process start.

A replica recomputes the manifest and refuses an entry whose `manifest` differs. In a chain with policy keys the member names of every body, manifest and payload match exactly at every depth, not case-insensitively, and only an optional member may be absent or null. Every signature and route manifest is canonical base64, and the `ca_key` is one PEM `PUBLIC KEY` block with only whitespace around it. A client pins `<cluster>:<policy key set digest hex>` and verifies the chain with `pkg/cdschain`, under the rules replicas hold it to; its golden vectors are `pkg/cdschain/testdata/policy_log_vectors.json`.

## Reads, writes and gossip

**Read** (every issuance, `/allowlist`, `/routes`, `/ha/chain`):
1. The replica reads the store head linearizably.
2. If the store is ahead, the replica walks the prev links (bounded) and adopts the verified entries.
3. If the store is behind on the replica's chain, the replica writes it forward. This covers rollback and wipe.
4. If the store is on another branch, the replica halts.
5. The replica then serves only if all of these hold:
   - it is the member of its slot;
   - its own attested build is accepted;
   - it is not halted;
   - a majority of the set, counting itself, answered one of its pings sent within T.

A replica answers `/ha/*`, `/healthz`, `/readyz`, `/metrics`, `/ca`, `/operator-keys`, `/measurements` and `GET` of an allowlist object or its signature whether or not it serves. `PUT /allowlist` and `PUT /routes` answer 409: a set takes writes as chain entries. Every other route answers 503 while the replica does not serve.
`/operator-keys` serves the launch file's keys, not the keys an `operator-keys` entry names; those are in the chain (`GET /ha/chain?from=0` is its first page).

**Write** (`POST /ha/entries`):
1. The replica reads the store head, as for a read, and refuses unless it serves.
2. It verifies the entry after its head and puts it.
3. It swaps the head with the store's compare-and-swap.
4. Only after that swap succeeds does it hold the entry.
5. It then runs one gossip round. The write is **done (200)** only if a majority, counting the writer, then holds the entry.

Retry an uncertain write by posting the same signed entry, body and signature,
to `POST /ha/entries`. If the replica holds that exact entry, it appends nothing
and does not reapply the payload. It runs a fresh gossip round as in step 5 and
returns the original entry's head, even when later entries exist; the old policy
does not become active again.

Overlapping retries of the same body and signature share one in-progress round.
Every caller still checks the store and serving state; completed rounds are not
cached for later retries. Cancelling the request that started the round can leave
its waiters unconfirmed; they retry the unchanged entry.

A newly signed copy of the same body has the same entry hash but is not an exact
retry and is refused (409). An exact retry remains valid after its signing key is
retired, because the held entry was verified under the authority at its original
position. The replica must still be serving. Seeing the entry in a chain read
alone does not establish confirmation.
An exact retry can also answer 202 or 503. Neither shows the entry is absent:
post the unchanged entry again.

Other answers:
- 202: committed, not confirmed. The write may have been applied.
- 409: another write won, or the entry does not follow the head. Nothing was applied.
- 422: the entry is invalid.
- 503: refused.

**Gossip**, every T/2:
- A ping carries the sender's head. The pong carries the receiver's head and the entries the pinger lacks.
- Both are signed with member keys.
- A pong counts toward serving only if it echoes the ping's nonce, and only while that ping was sent within the last T.
- A newer head is adopted from the peer, and the store is then written forward.
- Two different entries at one seq halt the replica. A halt is the only alarm that stops service.

## Genesis, joining, handoff

1. A replica boots pending, with a fresh member key and a fresh CA key.
2. `c8s ta ha genesis` collects every pending replica's member key and the first replica's CA key, signs entry 0 and posts it.
3. That replica writes entry 0 create-if-absent once the store answers.
4. The other replicas join by handoff. A replica whose store already holds a chain is no genesis candidate.

A giver hands the keys to a replica that answers "pending" at a slot's endpoint:
1. It checks the joiner's attestation against the builds accepted at its head.
2. It writes the `member` entry, which must be done.
3. It checks the joiner again, with a new attested connection, under the builds accepted at the new head.
4. It sends the chain, the CA key, any dropped branches and the store credential.

A giver whose own build is no longer accepted still gives. A halted replica gives nothing.

### Members and the CA key with policy keys

In a chain with policy keys the operator can neither choose the mesh CA key nor hand it to an instance of its choice.

**Genesis evidence.** A pending replica that knows its slot serves TEE evidence on `GET /ha/genesis` (`evidence`: a platform-tagged evidence envelope, as the attestation API returns it). Its report data is the 48 bytes

```text
SHA-384("c8s-genesis-member/v1" || 0x00 || u8(len(cluster)) || cluster || u32be(slot) || SHA-256(member key SPKI DER) || C)
```

zero-padded to the platform's report data size. `C` is the SHA-256 of the mesh CA key's SPKI DER on the replica at slot 0, which binds the CA key it generated itself, and 32 zero bytes at every other slot. A genesis names slot 0's CA key, as `c8s ta ha genesis` reads it, and carries each slot's evidence in `evidence`.

Before it starts on a genesis, from `POST /ha/genesis` or a handoff, a replica verifies every item through its attestation API under the builds the genesis accepts, for the cluster, slot and member key the genesis names. Exactly one item must bind the genesis `ca_key`. It refuses (422) a genesis with a missing, foreign or mismatched item.

The genesis evidence proves that a replica of an accepted build generated the CA key the genesis names before the chain existed. Once a replica holds the chain it also serves the [mesh CA evidence](#public-chain-and-mesh-ca-evidence), which binds the key in force to the chain's genesis and head and to a time; both come from the same attestation call, under distinct report data domains.

**Signed handoff.** A replica adopts a CA key only from a handoff signed by the member key of another slot at the handed head: a genesis member, whose evidence it verified, or a key a verified `member` entry names. The giver signs, with its member key and the detached ECDSA profile of chain entries,

```text
"c8s-cds-handoff-sig-v1" || 0x00 || u8(len(cluster)) || cluster || u64be(head seq) || head hash || SHA-256(sealed CA key)
```

and sends its slot as `giver` and the signature as `sig`.

**Giving the CA key.** A giver hands the keys only to a joiner the genesis names for its slot, or one whose `member` entry the giver answered done, and checks this on every attempt. A giver that wrote the joiner's `member` entry but heard no majority confirm it confirms that same entry again before a later attempt, so a giver cut off from the set hands nothing.

**Nodes entries.** A replica takes a `nodes` entry only when the launch file of every image is a worker document whose `ta.chain` names an entry of this chain before it. This is checked on `POST /ha/entries`, beside the other payload checks. A replica does not check it on an entry it adopts from the store or a peer, which a policy key signed.

## Fork recovery

Two entries at one seq halt the replicas that see both. `c8s ta ha resolve --seq S --keep H --endpoints ...`:
- reads every replica's status;
- refuses if a replica does not answer, unless it is named with `--assume-lost`, which needs `--lost-head`: the highest seq the lost replica may have held;
- refuses if a replica on the dropped side answered a write done at or after S;
- refuses if the dropped entry is the CLI's acknowledged head.

Each replica then drops the other branch. A replica holding the kept entry writes it over the store. A replica that held the dropped entry serves again only once it holds the kept one, from the store or a peer: the kept entry may be a done write.

A replica reports a fork at the first seq where it found two entries, which can be above the seq where the branches split. When a replica is still halted after the resolve, the command names the seq to resolve next.

Once the set serves again (it waits up to `--settle-timeout`, 30 s), the command writes the kept chain's allowlist again as a policy entry, above every head a replica held before the resolve and above `--lost-head`.
A node that pulled a dropped branch's allowlist then sees a higher version and fetches the kept one.
If the kept chain has no policy entry, the command says so; write the allowlist with `c8s allowlist`.

In a chain with policy keys the operator token alone settles nothing. Each resolution also carries `policy_sig`, a signature by a policy key in force at seq S-1, with the detached ECDSA profile of chain entries, over

```text
"c8s-cds-resolve-v1" || 0x00 || u8(len(cluster)) || cluster || u64be(S) || keep hash || drop hash
```

`c8s ta ha resolve --policy-key FILE` signs it, and the allowlist refresh with it. A replica refuses (422) a resolution without that signature. It also refuses one while it holds an entry at S unless it is halted on the fork between the two named entries, and answers 503 while it does not hold S-1. The command therefore skips a replica that holds S without the fork, and one that does not hold S-1 yet, which catches up from the others. A replica keeps the resolutions it took and hands them to a joiner, which verifies each and learns a dropped entry only from them.

Every done write prints `confirmed head N (hash)`: Trust Authority confirmed the entry at N. A `submit-policy` retry can confirm an entry that later entries already follow, so N is not always the chain's newest head; `status` shows that.

## What nodes pin

A worker document names `ta.chain: "<seq>:<hash>"` ([launch-configuration.md](launch-configuration.md)): the genesis, or a later entry as a reboot floor. nri-image-policy then:
1. reads the chain (the entries verify by signature);
2. requires the pinned entry and a chain that extends what it verified before;
3. confirms the head over attested TLS with a replica of a build accepted at that head;
4. when the accepted builds change, rewrites in place the Trust Authority pins its own clients load and the copy its pods mount, moves its allowlist pull to them, and hands them to its sandbox-digests endpoint. The chain counts as followed only once all of this is done, so a failed step is retried at the next pull.

nri-image-policy holds the chain in memory, so after a restart it reads the chain again from genesis. On a long chain the first follow can take a while. Each chain request has the pull timeout; the whole read has none. Until the first follow succeeds, the node uses its launch pins, installs no served allowlist, admits only its base allowlist and reports not ready; it retries with backoff. Checkpoints that let a node start from a later entry are follow-up work.

The genesis fixes for the boot where the node takes its allowlist from. Without `policy_keys`, it pulls the served allowlist and measures its digest as described in [allowlist-and-capabilities.md](allowlist-and-capabilities.md#measured-policy-history). With `policy_keys`, the node takes its policy from the verified chain:

1. Its position is the newest policy entry whose event it extended into its runtime register. The event of entry E is the journal line `sha256:<hex>` of `SHA-256("c8s-log-event/v1\x00" || H)`, H being E's entry hash (`policylog.EventLine`).
2. After each follow, when the newest policy entry at or before the confirmed head is newer than its position, the node extends that entry's event before it applies anything up to it: allowlist, pins or keys. It extends no event for a genesis, `member`, `secret` or `operator-keys` entry, and never an allowlist digest. At the journal cap it adopts nothing newer.
3. It installs the allowlist the chain holds at its position, whose SHA-256 is that entry's `manifest.allowlist`; an empty one leaves only the base allowlist. The served `GET /allowlist` is read only for the Trust Authority's time and certificate lifetime. The node keeps the allowlist a newer position replaced for the node delay (`--allowlist-node-delay`'s default, 90s) on its own monotonic clock, then installs the new one; the first one of a process goes in at once.
4. After a plugin restart in the same boot, it maps its journal onto the verified chain and takes its position from the last line. It refuses, and stays as it is, a journal line that names no policy entry, a chain that does not hold its position, and a head whose newest policy entry is below its position.
5. On a worker, it writes the policy keys in force to `/run/c8s-node/policy-keys` once they are in force, and an empty file for a chain without policy keys. A router whose node pins a chain (`/run/c8s-node/ta-chain`) verifies route manifests under that file at every poll: under the policy keys alone, under the launch operator keys when it is empty, and under nothing while it is missing.

A follow that fails is logged as an error. The node keeps its position, and counts as behind the Trust Authority once its certificate lifetime passes without a successful follow.

Every Trust Authority client of the node sends the pin in the `c8s-cds-pin` header. A replica names the pin back only when its chain holds that entry. A client refuses any other answer, so a set re-rooted under the same measurement is refused.
The clients that do this: get-cert, the sidecars, allowlist-proxy, ta-attest and nri-image-policy.

## Operator CLI (`c8s ta ha`)

| command | does |
|---|---|
| `status` | every replica's status |
| `genesis --cluster --version [--policy-keys]` | signs entry 0 (`--image-policy-file` pins the replicas and is the first accepted build); with `--policy-keys`, names those policy keys, collects every replica's genesis evidence and prints the policy pin |
| `prepare-policy --cluster --genesis --expect-head --file --policy-sha256 --out` | signs a reviewed canonical policy into a new native entry file without submitting it |
| `verify-policy --cluster --genesis --expect-head --file --policy-sha256` | checks a signed successor against the reviewed policy digest and current attested head without submitting it |
| `submit-policy --cluster --genesis --expect-head --file` | submits a prepared policy entry unchanged, without an operator private key |
| `observe-policy --cluster --genesis --expect-head --file` | verifies held policy confirmation and saves the confirmed head without submitting the entry |
| `accept-image --new-pin --version [--floor] [--force]` | accepts a build, optionally evicting builds below a version |
| `raise-floor --to [--force]` | evicts builds below a version |
| `accept-node --worker-document --worker-image` | admits a worker document: writes a `nodes` entry adding the worker image bound to the document's digest, after you confirm the facts it prints |
| `store-credential --file` | posts the store kubeconfig (one https server, inline CA, a token, a namespace) to every replica |
| `resolve --seq --keep [--assume-lost --lost-head] [--settle-timeout] [--policy-key]` | settles a fork |
| `policy-keys --keys` | replaces the policy keys of a set with policy keys, signed with `--policy-key` |
| `policy-pin --policy-keys --cluster` | prints the policy pin of a cluster and its genesis policy keys, from the files alone |

Notes:
- In a set whose genesis names policy keys, `--policy-key` signs the policy entries, and `--operator-key` is refused for them: `prepare-policy`, `accept-image`, `raise-floor`, `accept-node`, `policy-keys`, and the `c8s allowlist` and `c8s routes` writes. `c8s routes` then signs the write token with the policy key too. With `--policy-key` alone the CLI loads no operator key, and a cluster it has no record of needs `--genesis`. In a set without policy keys, `--policy-key` is refused. The other `c8s ta ha` commands, except `resolve`, do not take `--policy-key`.
- `accept-node` in a set with policy keys embeds the worker document in each added entry (`launch_file`), and before the first `nodes` entry starts from an empty set: the launch file's nodes are no policy key's word. It refuses a worker image that `c8s verify --policy-pin` would not accept: on TDX, each entry pins MRTD, RTMR[1] and RTMR[2].
- `genesis --policy-keys` refuses while any pending replica serves no genesis evidence. Before it posts the genesis it verifies every slot's evidence in-process against the `--image-policy-file` build, as a replica does before it starts ([Members and the CA key with policy keys](#members-and-the-ca-key-with-policy-keys)).
- Every command takes `--endpoints`; a write goes through the first replica that serves. `--url` names one replica instead.
- A set that a majority of the members' running builds are not in is refused without `--force` (U2).
- `accept-image` and `raise-floor` re-read the chain and retry a write another write beat (409) for up to `--retry-for` (default 1m).
- `c8s allowlist` and `c8s routes` write to a replica set as chain entries. A replica answers the old `PUT /allowlist` and `PUT /routes` with 409. `c8s secrets put` and `c8s secrets delete` write `secret` entries (see Secrets); `PUT /secrets` is checked like its `/ha` requests under the operator keys its chain names, from the genesis on.
- The CLI records, per cluster (`--state-dir`, default `c8s/ta-ha` in the user config directory), the genesis and its highest acknowledged confirmed head. It refuses a replica serving a chain without that head, or of another genesis. Without a record, writes require a genesis signed by `--operator-key` or explicitly pinned with `--genesis <hash>`.
- A write that may have been applied exits 3, as does a `c8s allowlist` write to a single Trust Authority that no answer confirmed. A genesis no answer confirmed exits 3 too and names its hash: once `c8s ta ha status` shows the replicas hold it, pass that hash as `--genesis`. One applied write exits 1 instead: Trust Authority confirmed it, but the local record names another genesis, or another hash at the same seq. The error says so; check `c8s ta ha status` for a fork.
- A successful CLI write syncs its acknowledged-head record, the state directory and that directory's parent before printing success. Before submitting a write, it creates the state directory if needed, creates and removes a file in it, and syncs it, so an unusable `--state-dir` refuses without submitting. Endpoint selection and genesis discovery can read replica status before this check. `genesis` also reads the cluster's record first and refuses one of another genesis. `resolve` durably saves its in-progress plan before sending a resolution. Concurrent commands retain the highest acknowledged head; retrying an equal or older head persists that record again. If Trust Authority accepts a write but the local record is not saved, the command exits 3 and names the accepted head. The new record may already be visible despite that error.
- Keep `--state-dir` on persistent, trusted local storage that supports file and directory sync. Its path must remain stable during use. The CLI needs read and write access to the state directory and read access to every physical ancestor through the filesystem root. Each directory must support sync. On preparation and every record save, it syncs this directory chain even when it already exists, including directories left by an interrupted or failed attempt. Symlinks and their lexical parent directories must already be durable. The `.chain` cache remains best effort; it does not replace the acknowledged-head record.

### Prepare a reviewed policy

Review the canonical allowlist file and obtain its SHA-256 independently of the
preparation command. Supply the intended cluster, trusted genesis and expected
predecessor independently too. Replace the uppercase placeholders:

```sh
c8s ta ha prepare-policy \
  --url https://TA_HOST:PORT --image-policy-file ta-pin.json \
  --state-dir durable-state --cluster CLUSTER --genesis GENESIS_HASH \
  --expect-head SEQ:HEAD_HASH --operator-key operator.pem \
  --file canonical-policy.json --policy-sha256 POLICY_SHA256 \
  --out policy.entry.json
```

In a set whose genesis names policy keys, pass `--policy-key policy.pem` in place of `--operator-key`.

The command requires attested HTTPS under the supplied Trust Authority pins and refuses
`--insecure`. It checks the target, expected head and remembered acknowledged
floor before establishing a genesis record or updating its verified-chain
cache. An explicit genesis remains binding when a record already exists.

The file must already contain canonical allowlist bytes, with no trailing
newline, and be at most 1 MiB ([less with the Kubernetes store](#the-chain)). `c8s allowlist export <file>` writes the
allowlist Trust Authority serves in that form: compact JSON of the normalized document. No
command rewrites an edited file into it, so re-serialize an edited file the same
way before computing its SHA-256. Preparation rejects a hash mismatch or
noncanonical input and preserves the exact checked bytes in the policy payload.
It refuses an existing output path, or one in a missing directory, before it
contacts Trust Authority. It validates the authorized signature and entry against the
verified predecessor, then creates a mode-0600 file containing the native `body`
and `sig`, and syncs it before reporting success.

Signing authorizes the entry at that position. Preparation does not submit it,
acknowledge its head, cache it as accepted policy or reserve its sequence. If
another entry takes that position, prepare a replacement with a new expected
head and output path; the original artifact stays unchanged.

### Verify a signed successor before publication

Check the signed artifact against the independently reviewed policy hash and the
head it is meant to extend:

```sh
c8s ta ha verify-policy \
  --url https://TA_HOST:PORT --image-policy-file ta-pin.json \
  --state-dir durable-state --cluster CLUSTER --genesis GENESIS_HASH \
  --expect-head SEQ:HEAD_HASH --file policy.entry.json \
  --policy-sha256 REVIEWED_CANONICAL_ALLOWLIST_SHA256
```

The command verifies the native signature, canonical policy bytes and saved
acknowledged floor, then requires fresh, serving status at exactly that
predecessor. It returns the full artifact hash, the candidate allowlist hash,
the predecessor and the proposed entry head.
`current_entries` contains the latest held `policy` and `routes` entries, with
their exact bodies and signatures. A missing type has no entry in the verified
log; `{}` identifies a bootstrap log without either type. These entries describe
the held predecessor and do not establish confirmation. An already-held candidate is refused;
use observation for accepted history. Validation sends only GETs, loads no
operator key and leaves the artifact, records and cache unchanged.

This does not confirm the predecessor or candidate, reserve a position, or prove
Git review or application readiness. Deployment tooling must independently check
the accepted Git baseline and phase gates. Another write can invalidate the
successor after validation. An absent local record is first use; callers must
detect and recover lost established state. ConfigMap size and byte round-trip
checks belong to publication. Any failed validation withholds JSON and exits 1.

### Submit a prepared policy

Transfer the reviewed entry file to the delivery machine. Supply the cluster,
trusted genesis, Trust Authority image pins and original predecessor independently of that
file. The delivery machine needs no operator private key:

```sh
c8s ta ha submit-policy \
  --url https://TA_HOST:PORT --image-policy-file ta-pin.json \
  --state-dir durable-state --cluster CLUSTER --genesis GENESIS_HASH \
  --expect-head SEQ:HEAD_HASH --file policy.entry.json
```

Submission verifies the policy log, the recorded acknowledged-head floor and the
entry's signature under the keys in force at its predecessor: the policy keys
in a chain with policy keys, the operator keys otherwise. It requires
attested HTTPS and sends the file's exact bytes without rewriting or signing.
It leaves the input file and verified-chain cache unchanged.
Without a record for the cluster, submission is first use and checks no
acknowledged-head floor.

An exact retry is allowed after later policies or operator-key rotation. Keep
`--expect-head` at the artifact's original predecessor. Finding the entry in the
log does not establish success: Trust Authority must freshly confirm that entry, and the CLI
must persist its acknowledgement. A retry confirms the original entry; it does
not make that policy current again or lower a newer local acknowledgement.

After exit 3, retain the artifact and rerun the same submission to establish
confirmation. A refused retry does not undo an earlier acceptance. If another
entry occupies the position, an operator must review and prepare a replacement
against the new head; submission never rebases the artifact.

### Observe a policy delivered by another writer

After ConfigMap consumption or manual delivery, check the unchanged artifact:

```sh
c8s ta ha observe-policy \
  --url https://TA_HOST:PORT --image-policy-file ta-pin.json \
  --state-dir durable-state --cluster CLUSTER --genesis GENESIS_HASH \
  --expect-head SEQ:HEAD_HASH --file policy.entry.json
```

The independent pins and predecessor have the same meaning as for submission.
Observation sends only reads and needs no operator key. It verifies exact body
and signature membership, then requires a fresh, serving replica to report a
matching held head and recorded confirmation of the entry or a descendant.
With `--endpoints`, it checks replicas in order until one supplies a verified
confirmation. Each attempt verifies the log and status from the same endpoint.
It saves that confirmation before printing JSON. `entry` identifies the artifact,
`confirmed` its confirming head, and `held` the observed head. `current` says
whether the artifact still supplies policy; `policy` identifies the policy entry
at `held`, and `policy_sha256` hashes its canonical allowlist bytes, the value
`prepare-policy --policy-sha256` takes.
A newer held head need not be confirmed. These results
prove neither Git publication nor application readiness.

The first endpoint that supplies a verified confirmation decides the result.
When none does, the command exits 3 if every endpoint only lacked the
confirmation: retry observation. It exits 1 if any endpoint failed otherwise:
it could not be read or verified, the verified predecessor did not match
`--expect-head`, or other bytes held the entry's position. A status head that
moved between the two reads counts as lacking the confirmation. A failed local save exits 3 and a
conflicting local record exits 1 (see `c8s ta ha status` for a fork); neither
prints success output. Replica restart can lose confirmation records;
the consumer or explicit manual submission must confirm again. Observation never
submits automatically. Keep `--state-dir` on durable storage: an absent record is
treated as first use, so callers must detect and recover lost established state.

## Deployment and upgrades

- Replicas must reach the node network: at issuance a replica dials the requesting node's sandbox-digests endpoint on port 1019.
- Routers and nodes reach the set through one endpoint name. Put the replicas behind DNS with a short TTL (for example 60 s) or a health-checked load balancer, and take a dead replica out of the name.
- A set of more than one replica keeps no sandbox ledger (see Secrets).

Upgrade the Trust Authority build in this order:
1. `accept-image` the new build.
2. Roll the replicas to it, one at a time.
3. Render the operator and system objects again: the operator first, the system objects only once a node with the new image exists.
4. Replace the nodes.
5. `raise-floor` to evict the old build.

After a `raise-floor`, a new worker needs a fresh worker document: an old one pins the evicted Trust Authority build, and `accept-node` refuses it.

## Failures

| failure | effect |
|---|---|
| one replica (a minority) dies or is cut off | the others serve; a replacement at its endpoint joins by handoff and writes its member entry |
| fewer than a majority reachable | every replica refuses (503 "unconfirmed") |
| store unreachable | reads, issuance and writes refuse; no halt |
| store wiped or rolled back | written forward from replica memory, the head moving every 64 entries so a re-seed cut short keeps its progress; after a failure the next attempt waits (250 ms, doubling to 10 s); no replica serves below what it holds |
| store withholds from a minority | that replica adopts newer entries from its peers within about T and writes its store forward (a WARN, not a halt). It refuses a write (503) while a member's latest gossip names a head above the store head it read |
| store withholds from a replica that takes writes before gossip reaches it | its write can take a seq the set already took: at most one write is done, the replicas that see both halt, `resolve`. The host can halt the set this way at any time |
| store accepts two swaps at one seq | at most one of the writes is done (two majorities intersect); the replicas that see both halt; `resolve` |
| a store head that does not verify (or claims a huge seq) | refused, bounded work |
| all replicas lost | the CA key is gone: re-root with a new cluster ID and re-pinned node launch documents |

Accepted windows and residuals:
- Under withholding, a replica may serve a stale head for at most T of its own monotonic time.
- If the host pauses a VM whose clock stops, the window is unbounded in wall time.
- A host that withholds the store from every replica but the writer, and cuts the writer off, can keep the others stale until an outside check notices (the CLI's acknowledged head).
- With the vendor co-signature removed, an operator can accept a build of their own, which could read the keys.
- A member whose build is no longer accepted still counts toward quorums until it is replaced.
- Pod clients follow the node's Trust Authority pins, so a long-running one keeps reaching Trust Authority after the replica set moves to a new build. get-cert, allowlist-proxy, ta-attest routing and the sidecars read them before every request and leave the connections made under another set ([armtls.md](armtls.md#the-handshake-and-pin-checks)). A pin file that does not parse, mid-rewrite, fails that one request or handshake; the next one reads it again.
- v1 never prunes the chain. Each entry is one ConfigMap in the cluster's etcd, and a re-seed after a wipe takes time linear in its length.

## Secrets

A set of more than one replica holds only operator-written secrets; a workload that asks it to generate one is refused (501). A single replica keeps them as a single Trust Authority does. Either mounts its secret endpoints even with empty initial nodes; workload release still requires an admitted inventory and the usual [authorization checks](secrets.md#what-the-ta-checks).

- `c8s secrets put` sends the value to a replica, which seals it (AES-256-GCM, under a key derived from the mesh CA key every replica holds) and keeps it in the store under a SHA-256 over a fixed prefix and the sealed bytes. The CLI then writes a `secret` entry naming the path and that hash. `c8s secrets delete` writes one with no hash.
- A replica releases a value only if the allowlist and the node images are the ones its request was checked under (503, ask again, otherwise), and only if the store's bytes hash that way to what the newest `secret` entry of the path names and open under the key. A store that rolls a value back or withholds it is refused, never served; the chain's own rules cover rolling back the entries.
- Release keeps no sandbox ledger: the replica asks the inventory the sandbox token names, bounded by the node addresses, as issuance does. It refuses a Pod CVM instance ID (`pcvm-`), which no node inventory vouches for; a Pod CVM takes its secrets as [pod-secrets.md](pod-secrets.md) describes. `c8s secrets explain` needs the ledger, so a set answers it with a refusal.
- Secrets are bound to the set's CA key: losing every replica, or a re-root, loses them as it loses everything else. The sealed values are in the store alone, which no replica writes forward: a store that loses one loses that secret until `c8s secrets put --overwrite` writes it again.
- A replica refuses a `secret` entry naming a value its store does not hold or that does not open for the path, so a path keeps the value it had.
- A `put` seals the value before it writes the entry. If the entry is refused, the sealed value stays in the store, released by no entry: resolve the cause the error names, then run the command again (`--overwrite` only to replace the value a path holds). If the write may have been applied (exit 3), check `c8s ta ha status` first, as for any write. The store collects no sealed value, so each such attempt, each replaced value and each deleted one stays there.
- A value is bounded by `--secrets-max-value-bytes`, and `PUT /secrets` is checked under the chain's operator keys.
- The `--mesh-ca` check covers the request that carries the value. The `secret` entry carries the path and the hash only; it is written as any `c8s ta ha` entry is, signed by an operator key on a chain the CLI verified.
- A `secret` entry is checked for its path alone, not against a grant. A path no workload entry's grant covers is held and released to no one ([secrets.md](secrets.md#what-the-ta-checks)).
- A replica or a worker built before `secret` entries refuses a chain that holds one. Write the first only once every replica and worker runs a build that reads them.
- `c8s volume create` against a set builds the volume and escrows its key, then asks you to store the key with `c8s secrets put`.
