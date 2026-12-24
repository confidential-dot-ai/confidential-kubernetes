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
2. Run `c8s ta ha genesis` with the generated `ta-pin.json` and `--endpoints` set to
   every replica's `<host>:<port>` in slot order. Genesis establishes
   the chain and accepted Trust Authority build; it admits no workers.
3. Create the worker document with that Trust Authority pin and the genesis entry in
   `ta.chain`. Run [`c8s ta ha accept-node`](launch-configuration.md#admitting-a-worker-document)
   with the document and worker image measurements. The signed entry admits
   that image bound to the document's exact digest.
4. Launch the worker with that document. Until its admission commits, Trust Authority
   refuses its node certificate and attested inventory callbacks. Changing the
   document requires another admission.

## The chain

An entry is a signed body: `{v, cluster, seq, prev, type, payload}`.
- The body is signed with `operatorauth.SignDetached`.
- An entry's hash is `SHA-256("c8s-cds-chain-entry-v1\x00" || body)`, where `\x00` is one zero byte and `body` is the exact signed body. The signature is excluded.

Entry types:

| type | payload | signed by |
|---|---|---|
| `genesis` | endpoints, one member key per slot, operator keys, the mesh CA public key, the accepted builds | an operator key of the launch file |
| `policy` | a whole canonical allowlist | an operator key |
| `routes` | the route manifest in the router's envelope | an operator key; the envelope's token, an operator key of the launch file (below) |
| `accepted` | the whole set of accepted Trust Authority builds (pin + version); every pin binds the one launch file | an operator key |
| `operator-keys` | the new writer keys | a current operator key |
| `member` | slot → member key | a current member key (written by a giver at handoff) or an operator key |
| `nodes` | the whole set of node images the Trust Authority certifies (a measurements document); every entry binds a launch | an operator key |
| `secret` | a secret path and the hash of its sealed value, or none to delete it | an operator key |

Notes on the rules:
- All accepted builds use the same TEE family and Trust Authority launch file. Each pin
  includes that family's required guest registers; TDX pins need RTMR[1] and
  RTMR[2] ([image pins](measurements.md)).
- Raising the build floor means writing an `accepted` set without the old builds. `c8s ta ha raise-floor` does that.
- Until the first `nodes` entry, a replica certifies the launch file's `nodes`. After one, `/attest`, the sandbox-digests callback and `/measurements` all follow the newest entry.
- A `nodes` entry replaces the whole set: removing an image means writing the set without it. The set must still name an image.
- A measured Pod launch key is no node or operator authority ([armTLS](armtls.md)). A replica checks this against the Pod launch keys of its own launch file, which every accepted build shares.
  - A `nodes` or `operator-keys` entry naming one is refused when submitted, and a replica whose chain's node images name one certifies no node.
  - A replica refuses a genesis, a handoff, and a chain from the store or a peer, in which the operator keys name one after any entry, even when a later entry removes that key. See [Failures](#failures).
- A submitted `routes` entry passes the checks of `PUT /routes`, and its envelope verifies as a router verifies it: the token is signed by one of the launch file's operator keys, the ones `/operator-keys` serves routers, and binds the manifest bytes (no expiry is checked). A replica refuses one that fails with HTTP 422 (`verify route write token: …`). A chain read from the store or a peer is not checked again.
  - `c8s routes` signs the entry and its token with the one `--operator-key`, so publish routes with a key that is both a writer of the chain and named by the launch file. A writer named only by `c8s ta ha genesis --operator-keys` or by an `operator-keys` entry can write every other entry, but not routes: routers would refuse its token.
  - A cluster installed with `c8s install --operator-keys` has its routers verify under that bundle instead of `/operator-keys` ([operator guide](operator.md)). Include every launch-file operator key in it, or leave it out; otherwise a replica can take a routes entry those routers refuse.
  - A routes entry taken before this check stays in the chain. If routers refuse its token, they keep their previous manifest until it goes stale. Recover with `c8s routes put` of a manifest above its revision, signed with a launch-file `--operator-key`: `add` and `rm` first verify the stored manifest, and fail on this one.
- There is no log key. A head is vouched for by the replica that serves it over attested TLS.
- Gossip is signed with member keys.

The store holds:
- the head `{v, cluster, seq, hash}` at `cds-<cluster>-head` (ConfigMap) or `/cds/<cluster>/head` (etcd);
- each entry at `cds-<cluster>-e-<hash>` (immutable ConfigMap) or `/cds/<cluster>/entries/<hash>`.

A store keeps the first bytes written under an entry's hash. One ConfigMap
holds an entry of at most 1 MiB, less than the 2 MiB the chain allows one, and
an entry carries its signed body in base64: with the Kubernetes store a policy
entry takes an allowlist of about 750 KiB. A replica refuses a submitted
entry its store cannot hold with HTTP 422, and the chain is unchanged. It
takes a genesis without that check, because it may have no store yet, so keep
a genesis within the limit: the store refuses a larger one when the replica
writes it. A genesis's operator keys are checked when it is taken
([Failures](#failures)).

### Public chain and mesh CA evidence

When route publication is on (`--publish-routes`; the worker chart and node
image turn it on, the cloud chart's `router.routePublication.enabled` defaults
off), the router serves its Trust Authority's chain and mesh CA evidence with no
authentication. The chain names the
allowlist, the route manifest, the node pins, the replica endpoints and the
paths and sealed-value hashes of operator secrets, so publishing the routes
makes all of them public.

- `GET /.well-known/c8s/log?from=N` answers the replica's `GET /ha/chain?from=N`: `{"entries":[{"body":"<base64>","sig":"<base64>"}],"head":{…}}`, at most 32 entries and 4 MiB of them from seq `N` on (`from` defaults to 0), and at least one entry when the chain holds one at or after `N`. The 4 MiB counts each body base64-encoded and its signature, so an encoded page stays well under the 16 MiB `c8s verify` reads. `head` is a hint; a client's verified head is the last entry it verified.
- `GET /.well-known/c8s/ca-evidence` answers the replica's `GET /ha/ca-evidence`: `{"cluster":"…","ca_cert":"<PEM>","genesis":"<hex>","head":{"seq":n,"hash":"<hex>"},"issued_at":<unix seconds>,"evidence":"<base64>"}`, its TEE evidence over `SHA-384("c8s-mesh-ca/v1" || 0x00 || u8(len(cluster)) || cluster || SHA-256(SPKI DER of ca_cert's key) || genesis || u64be(head seq) || head hash || u64be(issued_at))`. `ca_cert` is the one mesh CA certificate in force. A replica takes it again every 10 minutes and whenever its head moves, and answers 503 until it holds a chain.

The router's `ta-attest` sidecar serves a copy of both, refreshed from the
replica on a request at most every 5 seconds, failed or not, so its clients'
reads do not reach the Trust Authority. A refresh reads the evidence, then the
chain, and keeps each read that succeeds, so a replica that cannot attest
still has its chain published. A chain that no longer extends the copy
replaces it: after a re-root at once, after a fork resolution once its
replica writes past the cut. A replica serving a prefix of the copy, as one
behind, leaves it as it is. Each copy is served however old while its
reads fail: a client judges the evidence's age itself. Without a copy, a path
answers its own read's failure: 404 when the Trust Authority is no replica
set, 503 with `Retry-After: 5` when it serves nothing yet, and 502 otherwise.
The router verifies nothing, but keeps its evidence copy naming a genesis and
head its chain copy holds, as a client requires: other evidence, as from a
replica ahead of the one that served the chain, is held back; while no evidence is held, the path answers the chain read's
failure, or 502 when that read succeeded. A client reads the evidence before the
chain, so the chain it reads holds that head too. `c8s verify --ta-images` verifies them ([verify.md](verify.md#verify-with-nothing-but-the-routers-address)).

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
2. If the slot names a different key, it writes a `member` entry and waits for it to be done.
3. It refreshes from the store and pins the accepted builds for a fresh attested connection to the joiner.
4. After the handshake it refreshes again. If the accepted builds now differ from the pinned set, it stops. An intervening change reversed before this check is invisible.
5. It sends the chain at that last head, the sealed CA key, any dropped branches and the store credential.

At **each** refresh the giver checks under its lock that it holds the
refreshed head, the slot names the joiner and it has no fork. Recent gossip
from a member above the head the store held **when read**, before the giver
wrote it forward, stops the attempt. This guards against a store withholding
a newer entry. Even a member at the giver's own written-forward head can
therefore force a retry on a later round.

The head can advance between checks. The final check takes the handoff
snapshot under the same lock, so an unrelated entry can travel with the
keys. A giver removed from the accepted builds before step 3 can still
help a replacement join. A later build removal, slot reassignment or fork
learned after the final check does not cancel a handoff already in progress.

Each attempt needs a fresh connection. The transport must finish attestation
before reading the body and must never replay it on a retry.

Allow for the handshake within the joiner's `--read-header-timeout`
(default 5s). Set both `--read-timeout` and `--write-timeout` (default 10s
each) above the giver's `--ha-store-timeout` (default 5s). The final refresh
has one store timeout for walking the chain and writing it forward. Budget
extra time for the handshake, sealing, encoding and transferring the full
body, starting the joiner and returning its response. A write timeout can
hide success from the giver. It does not undo a completed `Start`, and the
joiner will no longer answer as pending on the next attempt.

## Fork recovery

Two entries at one seq halt the replicas that see both. `c8s ta ha resolve --seq S --keep H --endpoints ...`:
- reads every replica's status;
- refuses if a replica does not answer, unless it is named with `--assume-lost`, which needs `--lost-head`: the highest seq the lost replica may have held;
- refuses if a replica on the dropped side answered a write done at or after S;
- refuses if the dropped entry is the CLI's acknowledged head.

Each replica then drops the other branch. A replica holding the kept entry writes it over the store. A replica that held the dropped entry serves again only once it holds the kept one, from the store or a peer: the kept entry may be a done write.

A replica reports a fork at the first seq where it found two entries, which can be above the seq where the branches split. When a replica is still halted after the resolve, the command names the seq to resolve next.

Once the set serves again (it waits up to `--settle-timeout`, 30 s), the command writes the kept chain's allowlist again as a policy entry, above every pre-resolution head, every verified `store_refused_through` and `--lost-head`.
A node that pulled a dropped branch's allowlist then sees a higher version and fetches the kept one.
If the kept chain has no policy entry, the command says so; write the allowlist with `c8s allowlist`.
If a [new pinning rule](upgrade.md) rejects the kept allowlist, repair it with `c8s allowlist`. Rerun the same `c8s ta ha resolve` with `--lost-head` and every applicable `--assume-lost`. The saved plan refreshes above all pre-resolution heads, verified `store_refused_through` values and `--lost-head` before removal.

### Recover a refused store entry

A signed entry that leaves a Pod launch key among the operator keys produces `store_refused` in `c8s ta ha status`. Call its seq S and hash H. On older builds verify both from the signed store chain. A malformed head or bad signature alone gives no entry to drop.
`store_refused_through` bounds the tail. Replicas verify sequence, previous hash, signature and entry validity under the branch's evolving keys until the first invalid entry. They do not reapply the writer policy, so entries signed by or retaining the refused key can raise the bound.

1. Pause writes and client traffic. Check every operator's `<cluster>.json`. Each `acknowledged` head must be below S or verified on the surviving chain. The CLI checks only its own directory. Restarts lose done records. Stop if uncertain.
2. Preserve live CA holders. Fence lost, lagging or divergent slots, including unreachable slots that might hold H. Remove their traffic routes and block all paths to the shared store, peers and clients, including existing connections. Verify isolation from both sides with access logs and connection tests. Stop if uncertain. A partition alone cannot establish loss.
   The store credential is shared. Keep each fence through replacement or verified rejoin. `--assume-lost` only permits a missing response. It neither isolates a slot nor exempts one that answers.
3. Set N at least as high as S, every reported `store_refused_through` and every seq the rejected branch might have served. Record B, the maximum of N, all pre-resolution `held.seq` values, verified refused tails and the `held` bound of any saved `<cluster>.resolve` plan. A retry excludes that plan's own refresh writes. A superseding plan counts current heads too, which can add writes but preserves the safety bound.
4. Resolve reported forks first with `--keep`. If a responding replica adopted H, stop and inspect. Use `--keep` to discard H only if it loses a confirmed fork and the [fork checks](#fork-recovery) pass. Before `--drop`, check every responding replica with a chain. Either all lack S or all hold the same entry there, distinct from H. If only some hold S, stop and verify convergence or fence divergent slots. Every respondent must report `can_drop: true` and all refusals must match S and H. If a respondent lacks this capability, use step 6.
   Run `c8s ta ha resolve --seq S --drop H --lost-head N --endpoints ...` with `--assume-lost` for each fenced, missing slot. The first drop requires at least one match. Once halts clear it can replace an unfinished keep plan and retain its bound. The next store read writes the surviving head over H's branch.
5. If interrupted, retry from the same [state directory](#operator-cli-c8s-ta-ha) with the same `--seq` and `--drop`. Repeat `--lost-head` once per attempt and `--assume-lost` once per still-missing fenced slot. Raise N and B for any higher refused tail or newly discovered seq the branch could have served. Only a matching drop plan allows a retry without a refusal.
   For a new fork use `--keep` in the same directory with `--lost-head B` and the same applicable `--assume-lost` flags. This replaces the drop plan and carries its bound forward. If a matching refusal still blocks refresh, return to step 4. After repair without a drop plan, verify write-forward and policy refresh below. Do not start a fresh drop.
6. **Older builds only.** A missing `can_drop` stops the CLI before it saves a drop plan. Any existing plan stays intact. Use manual repair only when store reads prevent confirmed writes, including the `member` write for [handoff](#genesis-joining-handoff).
   Without `store_refused_through`, verify the stored entries through the readable head. Include that seq in B along with N, all responding heads, any reported tails and any prior plan bound. Stop if you cannot bound the branch or verify the fence.
   Every unfenced replica must hold the same verified surviving prefix through the chosen head (normally S−1 or the resolved fork head), without H. Otherwise stop. Replace only the head with that verified `held` JSON.
   Update `data.head` on ConfigMap `cds-<cluster>-head` with its observed `resourceVersion`, or compare the exact old value and put the new one at etcd key `/cds/<cluster>/head` in one transaction. Stop on conflict. Never delete the head. A [wipe](#failures) allows rollback by a laggard.
   After verifying the repair, resume any retained plan on upgraded builds with `--lost-head B` and `--assume-lost` for every still-missing fenced slot. The repaired head no longer exposes the rejected tail. If abandoning the plan, record B before removing `<cluster>.resolve`.

For either route, confirm the surviving policy at a seq above B. `resolve` appends from head+1 through B+1 if needed (one write if the head is already at or above B). Increase `--settle-timeout` for long tails. On a pinning refusal, repair with `c8s allowlist` and retry any retained plan. For manual refresh or a missing policy, repeat `c8s allowlist` until the confirmed policy seq exceeds B.
Upgrade and hand off to replacements on approved builds as needed. Keep old slots fenced, including any that adopted H. Verify rejoining slots follow the surviving chain without H before restoring access. Replace dropped `ta.chain` pins and reboot every worker that followed H, even with a surviving pin. Check worker chains and policies before restoring traffic and writes.

Every done write prints `confirmed head N (hash)`: Trust Authority confirmed the entry at N. A `submit-policy` retry can confirm an entry that later entries already follow, so N is not always the chain's newest head; `status` shows that.

## What nodes pin

A worker document names `ta.chain: "<seq>:<hash>"` ([launch-configuration.md](launch-configuration.md)): the genesis, or a later entry as a reboot floor. nri-image-policy then:
1. reads the chain (the entries verify by signature);
2. requires the pinned entry and a chain that extends what it verified before;
3. confirms the head over attested TLS with a replica of a build accepted at that head;
4. when the accepted builds change, rewrites in place the Trust Authority pins its own clients load and the copy its pods mount, moves its allowlist pull to them, and hands them to its sandbox-digests endpoint. The chain counts as followed only once all of this is done, so a failed step is retried at the next pull.

nri-image-policy holds the chain in memory, so after a restart it reads the chain again from genesis. On a long chain the first follow can take a while. Each chain request has the pull timeout; the whole read has none. Until the read finishes, the node uses its launch pins. Checkpoints that let a node start from a later entry are follow-up work.

Every Trust Authority client of the node sends the pin in the `c8s-cds-pin` header. A replica names the pin back only when its chain holds that entry. A client refuses any other answer, so a set re-rooted under the same measurement is refused.
The clients that do this: get-cert, the sidecars, allowlist-proxy, ta-attest and nri-image-policy.

## Operator CLI (`c8s ta ha`)

| command | does |
|---|---|
| `status` | every replica's status |
| `genesis --cluster --version` | signs entry 0 (`--image-policy-file`, read once, pins the replicas and is the first accepted build) |
| `prepare-policy --cluster --genesis --expect-head --file --policy-sha256 --out` | signs a reviewed canonical policy into a new native entry file without submitting it |
| `verify-policy --cluster --genesis --expect-head --file --policy-sha256` | checks a signed successor against the reviewed policy digest and current attested head without submitting it |
| `submit-policy --cluster --genesis --expect-head --file` | submits a prepared policy entry unchanged, without an operator private key |
| `observe-policy --cluster --genesis --expect-head --file` | verifies held policy confirmation and saves the confirmed head without submitting the entry |
| `accept-image --new-pin --version [--floor] [--force]` | accepts a build, optionally evicting builds below a version |
| `raise-floor --to [--force]` | evicts builds below a version |
| `accept-node --worker-document --worker-image` | admits a worker document: writes a `nodes` entry adding the worker image bound to the document's digest, after you confirm the facts it prints |
| `store-credential --file` | posts the store kubeconfig (one https server, inline CA, a token, a namespace) to every replica |
| `resolve --seq (--keep \| --drop --lost-head) [--assume-lost --lost-head] [--settle-timeout]` | settles a fork, or drops a store entry the replicas refuse |

Notes:
- Pass either `--endpoints` or `--url`, not both. `--endpoints` lists every replica in slot order; a write goes through the first replica that serves. `--url` names one replica.
- `genesis` and `resolve` act on every replica, so they take only `--endpoints` and refuse `--url`.
- In `status`, `serving` is absent while the replica serves and otherwise gives the reason, a store it cannot read included. The replica reads no store to answer: it reports the last store read it finished. It starts one about every T/2 and waits out a slow one (`--ha-store-timeout`), so `serving` can trail the store by that timeout or more, after a new store credential too. `store_error` is that read's failure alone.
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
entry's signature under the operator keys at its predecessor. It requires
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
| store unreachable, or no store credential yet | reads, issuance and writes refuse; no halt. The replica's status gives a reason under `serving` until a store read succeeds: a node confirms no head with it and keeps the pins it holds, and `verify-policy`, `observe-policy` and a write through `--endpoints` do not take it for a serving replica |
| store wiped or rolled back | written forward from replica memory, the head moving every 64 entries so a re-seed cut short keeps its progress; after a failure the next attempt waits (250 ms, doubling to 10 s); no replica serves below what it holds |
| store withholds from a minority | that replica adopts newer entries from its peers within about T and writes its store forward (a WARN, not a halt). It refuses a write (503) while a member's latest gossip names a head above the store head it read |
| store withholds from a replica that takes writes before gossip reaches it | its write can take a seq the set already took: at most one write is done, the replicas that see both halt, `resolve`. The host can halt the set this way at any time |
| store accepts two swaps at one seq | at most one of the writes is done (two majorities intersect); the replicas that see both halt; `resolve` |
| a store head that does not verify (or claims a huge seq) | refused, bounded work. A head record that does not decode, or one whose entries the replica cannot read back to its chain, names no entry for `resolve --drop`: the replicas serve again once the store's head names an entry they hold, or once the head's ConfigMap or etcd key is deleted, after which they write the store forward as after a wipe. A ConfigMap left in place without its head is refused, not written forward |
| the store, or a peer's answer, extends the replica's chain with an entry after which the operator keys name a Pod launch key | the replica adopts the entries before it and stops there; no halt. While the store's head is at or past such an entry, its reads, issuance and writes refuse (a write gets 503), and `c8s ta ha status` names the entry's seq under `store_error`, and under `serving` unless another reason comes first, and names the entry under `store_refused`. It serves again once the store's head is an entry it holds, which [`resolve --drop`](#recover-a-refused-store-entry) brings about. A peer's answer that carries such an entry does not count toward the majority. An entry at a seq the replica holds with another hash is a fork instead, as above |
| a genesis in which the operator keys name a Pod launch key | refused; the replica stays pending and takes a corrected genesis |
| a handoff of a chain in which the operator keys name a Pod launch key | refused; the replica holds no chain and waits for a handoff it accepts |
| all replicas lost | the CA key is gone: re-root with a new cluster ID and re-pinned node launch documents |

Accepted windows and residuals:
- If the joiner's build is removed after the final store read, the joiner can still receive the CA key and store credential. Learning of the change stops it serving but cannot revoke those secrets.
- If a `member` entry reassigns the slot after that read, the old member can likewise receive and retain both secrets even after it stops serving.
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
- A replica releases a value only if the allowlist and the node images are the ones its request was checked under and no retiring component set then in force has reached its deadline (503, ask again, otherwise), and only if the store's bytes hash that way to what the newest `secret` entry of the path names and open under the key. A store that rolls a value back or withholds it is refused, never served; the chain's own rules cover rolling back the entries.
- Release keeps no sandbox ledger: the replica asks the inventory the sandbox token names, bounded by the node addresses, as issuance does. It refuses a Pod CVM instance ID (`pcvm-`), which no node inventory vouches for; a Pod CVM takes its secrets as [pod-secrets.md](pod-secrets.md) describes. `c8s secrets explain` needs the ledger, so a set answers it with a refusal.
- Secrets are bound to the set's CA key: losing every replica, or a re-root, loses them as it loses everything else. The sealed values are in the store alone, which no replica writes forward: a store that loses one loses that secret until `c8s secrets put --overwrite` writes it again.
- A replica refuses a `secret` entry naming a value its store does not hold or that does not open for the path, so a path keeps the value it had.
- A `put` seals the value before it writes the entry. If the entry is refused, the sealed value stays in the store, released by no entry: resolve the cause the error names, then run the command again (`--overwrite` only to replace the value a path holds). If the write may have been applied (exit 3), check `c8s ta ha status` first, as for any write. The store collects no sealed value, so each such attempt, each replaced value and each deleted one stays there.
- A value is bounded by `--secrets-max-value-bytes`, and `PUT /secrets` is checked under the chain's operator keys.
- The `--mesh-ca` check covers the request that carries the value. The `secret` entry carries the path and the hash only; it is written as any `c8s ta ha` entry is, signed by an operator key on a chain the CLI verified.
- A `secret` entry is checked for its path alone, not against a grant. A path no workload entry's grant covers is held and released to no one ([secrets.md](secrets.md#what-the-ta-checks)).
- A replica or a worker built before `secret` entries refuses a chain that holds one. Write the first only once every replica and worker runs a build that reads them.
- `c8s volume create` against a set builds the volume and escrows its key, then asks you to store the key with `c8s secrets put`.
