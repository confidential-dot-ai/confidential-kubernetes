# Changelog

Notable changes to C8s are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow the
rules in [docs/releases.md](docs/releases.md#version-rules).

Releases older than the oldest section below have no entry here: read their
changes from the commit history between their tags.

## [Unreleased]

### Added
- `c8s ta ha prepare-policy` checks the signed policy entry's gzip-compressed
  size against the 1 MiB Kubernetes ConfigMap limit before writing `--out`, and
  `c8s ta ha verify-policy` checks it offline before contacting Trust Authority.
  Both warn on stderr at 75% or above on success, `prepare-policy` prints
  encoded and compressed byte counts, and `verify-policy` JSON output adds
  `entry_bytes`, `compressed_bytes` and `store_limit_bytes`
  ([docs/ta-ha.md](docs/ta-ha.md#prepare-a-reviewed-policy)).
- In `acme` mode a router pod answers a CA's HTTP-01 challenge for a token that
  another router pod holds, so a rolling update can issue the new pod's
  certificate while the old one serves
  ([docs/routes-evidence.md](docs/routes-evidence.md#acme-challenges-between-replicas)).
  The old pod has to run this release already: roll onto it with `Recreate`,
  unless the router is on NodePorts
  ([docs/launch-configuration.md](docs/launch-configuration.md#a-workers-control-plane)).

### Changed
- The Trust Authority Kubernetes chain store gzip-compresses newly written
  chain entries and sealed secrets under `binaryData["entry.gz"]` while
  continuing to read legacy `binaryData["entry"]` ConfigMaps, and the optional
  policy input ConfigMap accepts either key. During a rolling upgrade from a
  pre-compression build, do not run `c8s secrets put` mid-roll, do not submit
  any chain entry whose uncompressed encoded form exceeds 1 MiB (such as a
  large policy or routes entry) until all replicas run the new build, and do
  not roll back all replicas after an `entry.gz` ConfigMap has been written
  ([docs/ta-ha.md](docs/ta-ha.md#deployment-and-upgrades)).

## [0.145.0] - 2026-12-27

### Added
- Workers can keep idle router connections to selected static workloads for
  up to 10 seconds with [`router.longKeepAliveWorkloads`](docs/launch-configuration.md#fields).
  Other backends keep the one-second default.
- The pod CVM provider's optional `cloudCAFile` names the CA certificates it
  trusts for the Cloud API in place of the system roots
  ([docs/pod-cvm-provider.md](docs/pod-cvm-provider.md)).

### Changed
- GPU workers run NVIDIA driver 595.112.13 (was 595.71.05), which fixes GSP
  heap exhaustion that made B300 GPUs unusable after about five days. The
  worker's GPU attestation runtime is built against NVIDIA's attestation SDK
  2026.11.23 (libnvat 2.1.0), which this driver needs, and no longer bundles
  libxml2 or ICU. This changes worker image measurements; replace GPU workers
  to roll it out.
- The router reuses connections from nginx to the routing listener and
  keeps up to 64 idle connections per static workload pool, up from 32
  ([route evidence](docs/routes-evidence.md)).
- **Breaking:** the CLI's Trust Authority and router connections require
  Intel's current collateral to rate a TDX platform `UpToDate`, as `c8s verify`
  does. A workstation that cannot reach Intel PCS passes
  `--tdx-collateral-profile`, which `c8s install` now also takes
  ([docs/verify.md](docs/verify.md#require-a-current-intel-tcb-on-tdx)).
- **Breaking:** an entry with a `secrets` grant must pin every container's
  `env`: `deny`, `exact`, or `match` with only `exact` matchers and no
  `serviceLinks`. The write path refuses an entry that leaves it to the host,
  and release refuses one stored before; `c8s allowlist lint` drops its
  warning for that shape, which no longer parses
  ([docs/upgrade.md](docs/upgrade.md#entries-with-grants-need-a-pinned-env)).
- **Breaking:** the pod CVM provider refuses to start unless `cloudURL` is an
  `https` URL with a host and no user info, query or fragment, since it sends
  its Cloud bearer token there, and it reaches the Cloud API over TLS 1.3 only
  ([docs/pod-cvm-provider.md](docs/pod-cvm-provider.md)). An operator
  configured with an `http` `cloudURL` fails to start
  ([docs/upgrade.md](docs/upgrade.md#the-pod-cvm-provider-needs-an-https-cloud-url)).
- The Pod CVM provider reports possible orphan instances without deleting them.
  [Check ownership across clusters](docs/upgrade.md#pod-cvm-instance-ownership)
  before removing an instance manually.

### Fixed
- A Trust Authority replica checks the store again after attesting a
  joining replica. It withholds the keys if the accepted builds or the
  joiner's membership changed during the handshake
  ([handoff](docs/ta-ha.md#genesis-joining-handoff)).
- After a plugin restart, which a containerd restart causes, the node's
  inventory refuses to report a pod that was already running, so that pod gets
  no secret and no mesh certificate until it is recreated. The runtime lists
  only containers that still exist and have not exited, so the restarted plugin
  could report a smaller set than the pod ran and match an entry it should not
  ([docs/secrets.md](docs/secrets.md#the-report-is-a-high-water-mark)).
- The Pod CVM provider releases a deleted Pod's instance during the grace
  period once the guest reports completion or Cloud reports the instance
  has ended. Polling observes Cloud's retry delay even when another Pod
  update arrives during the wait. Up to eight background checks can run
  without blocking the reconciliation of other Pods.
- The router tunnel no longer forwards sealed header names with an underscore
  to backends, so a client cannot pass `X-C8s_Exporter` to a backend that folds
  `_` into `-` ([docs/routes-evidence.md](docs/routes-evidence.md)).
- `c8s ta config new` and configuration readers reject component sets in
  the allowlist seed. Previously the Trust Authority rejected the generated
  configuration only at startup.
- The router retires its pooled backend connections once the workload
  backend leaf one of them accepted expires, not only the router leaf it
  presented, so a busy connection no longer serves requests past the
  backend's leaf
  ([docs/routes-evidence.md](docs/routes-evidence.md)).
- `c8s ta ha genesis` uses the same pin document to verify every replica
  and to sign entry 0, even when the file changes during the command.
- A Trust Authority replica whose last store read failed, or that has no store
  credential yet, says so under `serving` in `c8s ta ha status`. Before,
  `serving` was empty while the replica refused issuance, policy reads and
  writes, so a node could confirm a head with it, `c8s ta ha verify-policy`
  could pass, and a write through `--endpoints` could pick it over a replica
  that serves. A store read its client abandons no longer counts as a store
  fault, though a write-forward of a store that is behind, cut short the same
  way, still delays the next one. [docs/ta-ha.md](docs/ta-ha.md#failures)
  describes what a store fault does.
- `c8s ta ha prepare-policy --out` syncs the directory the signed entry was
  created in when the path follows a symlink and then `..`. Before, it synced
  the directory the path names once `..` is resolved as text, so a crash could
  lose the new file.

## [0.144.0] - 2026-12-19

### Added
- `c8s volume create --unencrypted --verity-salt <64 hex>` fixes the verity
  salt, so the same source, salt and erofs-utils version give the same root
  hash ([docs/volumes.md](docs/volumes.md)). Without it each build still draws
  a fresh salt.
- volumed `--share-immutable` opens each immutable volume once on the node for
  every pod presenting the same key and root hash, so they share one page
  cache, and `--shared-linger` keeps an unencrypted volume open that long after
  its last pod, so a restarted pod reads it from memory. Both are off by
  default ([docs/volumes.md](docs/volumes.md#sharing-one-stack-between-pods)).

### Changed
- **Breaking:** volumed creates each verity mapping with `dmsetup` and the
  device-mapper UUID `C8S-VERITY-<root hash>-<suffix>`, so a pod can read the
  root hash its mount is checked against from
  `/sys/dev/block/<major:minor>/dm/uuid`, and gives it a 4 MiB read-ahead
  ([docs/volumes.md](docs/volumes.md#opening-a-volume)). A node of this release
  reports the new and the old UUID as `verified`; an older node refuses a
  container mounting an unencrypted volume through the new one, so roll the
  node image before volumed
  ([docs/upgrade.md](docs/upgrade.md#verity-mappings-carry-the-root-hash-in-their-uuid)).
- **Breaking:** when an attest-pq request asks for the router key, the
  handshake's transcript, and so its report data, also commits the key ID and
  encapsulation key
  ([docs/routes-evidence.md](docs/routes-evidence.md#transcripts)). A
  handshake without `router_key` is unchanged. A client that asks for the
  router key needs a c8s-verify-js release with the same rule.
- `c8s verify` of a saved attest-pq response that carries `router_key` also
  verifies the key's `proof`.

### Fixed
- The cloud chart refuses `router.tunnel` limits under which `ta-attest`
  exits at start (`clientRate * 300 + clientBurst` over 2097152, or
  `sessionRate * 120 + sessionBurst` over 524288), instead of rendering a
  router that never becomes ready.

## [0.143.0] - 2026-12-18

### Added
- An attest-pq client may ask for the replica's router key with
  `"router_key": true`. The bundle carries the key signed by the mesh leaf
  over the handshake's transcript, and senders that hold only the key's public
  values seal each request to it, naming the route and router digests it may
  be routed under
  ([docs/routes-evidence.md](docs/routes-evidence.md#send-without-a-session-the-router-key)).
- The router's nginx writes one access log line per response with status 429
  or 5xx, `{"level":"info","msg":"front door response","status":502}` on
  standard output, so operators can count the front door's refusals and
  failures. The line names nothing of the request: no client address, request
  line, host or user agent. nginx writes the lines in batches about once a
  minute ([docs/operator.md](docs/operator.md)).

### Changed
- The attest-pq tunnel's limits are configurable and higher by default. Open
  tunnel connections per client address go from 64 to 512 (worker document
  `router.maxTunnelConnectionsPerClient`, cloud chart
  `router.tunnel.maxConnectionsPerClient`). Tunnel requests per client address
  go from 400/s (burst 800) to 2000/s (burst 4000), and per session from 200/s
  (burst 400) to 2000/s (burst 4000), set by new ta-attest flags and cloud
  chart values. A session's replay window grows with its rate, and a tunnel
  request is charged to its session only after it authenticates
  ([docs/routes-evidence.md](docs/routes-evidence.md)).

## [0.142.0] - 2026-12-18

### Changed
- **Breaking:** the attest-pq tunnel uses a new record layer. Any sender
  holding a session's ID and request secret can use the session, each request
  carries a random ID and a timestamp, and responses stream frame by frame. A
  replayed request gets 400 `request_replayed`. Clients on the earlier record
  layer get 400 `channel_error` and need the matching c8s-verify-js release
  ([docs/routes-evidence.md](docs/routes-evidence.md#the-attest-pq-tunnel)).
- The router's nginx passes tunnel responses on unbuffered.
- **Breaking:** the attest-pq tunnel seals every answer to a request that
  authenticated, refusals included, as HTTP 200. A request's key is salted
  with its timestamp, its plaintext is decoded strictly, and it is refused
  with `request_expired` behind the replay window and `clock_skew` more than
  60 s ahead of the router's clock
  ([docs/routes-evidence.md](docs/routes-evidence.md#sealed-refusals)).
- An attest-pq client may ask for a following session with
  `"follow_digests": true` in its handshake request. A route or router digest
  change does not end a following session, and its requests may name the
  digests they hold to, so its clients can continue across a change, or avoid
  the refusal by naming the next digest first. A strict session, the default,
  holds to its handshake's digests, refuses a request that names any, and ends
  with its first digest refusal.
  A client that names digests asks for a following session and derives its
  request secret under `c8s-verify/v2/request-follow`
  ([docs/routes-evidence.md](docs/routes-evidence.md#continue-across-a-change)).
- The attest-pq bundle states `session_idle_ttl` and `session_max_age`, and
  `ta-attest` refuses a `--session-max-age` above 24 h.
- A session ID starts with a tag naming the router replica that issued it, and
  any replica relays a tunnel request to that replica. A relay that breaks
  after sending begins gets 502 `relay_failed`; the request may have run
  ([docs/routes-evidence.md](docs/routes-evidence.md#relay-between-replicas)).

### Removed
- **Breaking:** `pkg/allowlist` removes the unused `Workload.HostIndependent`
  method, which does not have a direct replacement. Use `PinnedForGrant` for
  secrets grants, `PinnedForEgress` for declared egress, or `ArgvPinned` and
  `MountsPinned` for the individual argv and mount checks.
- **Breaking:** `nri-image-policy` removes the unused `policy.label_rules`
  configuration key and rule engine, and daemon startup now rejects unknown
  YAML keys (including `policy.label_rules`). Regenerate node configs with the
  matching chart or worker image, or delete `policy.label_rules` from manually
  managed configurations before upgrading.

### Fixed
- A `c8s allowlist` edit against a Trust Authority replica set is conditional
  on the allowlist it was made from, not only on its version. After
  `c8s ta ha resolve` keeps one branch of a fork, the kept allowlist can have
  the version the dropped one had; an edit made from the dropped allowlist is
  now read again and applied to the kept one, where it overwrote it before.
- `c8s verify --ta-images` verifies routers on AMD SEV-SNP workers. Their
  verdict is at best partial (exit 4): `not_proven` names the node's policy
  history, which SEV-SNP does not measure. Intel TDX workers keep the RTMR[3]
  policy-history pin.
- Injected `c8s-secret` and `c8s-volume` sidecars now probe `/secret-readyz`
  and `/volume-readyz` on the pod mesh endpoint (`:15021`) and stay unready
  until every requested secret is written or encrypted volume is opened, keeping
  pods with refused grants out of Service readiness. Roll out the
  operator/webhook, `get-cert`, and `armtls-mesh` images together; see
  [docs/upgrade.md](docs/upgrade.md#secret-and-volume-readiness-needs-matching-images).
- `nri-image-policy` now refuses container creation for an expired component set
  with a liftable creation denial and explicit component-set reason after
  verifying sandbox integrity, so replacement pods created during a retirement
  window recover automatically after `c8s allowlist components unretire`.
- `nri-image-policy` records each fs-verity digest the start check measured
  and judges a file a later check cannot measure on that digest. Before, after
  an enforcer restart, a pod whose completed init container binds an
  `fsVerityFile` file matched no allowlist entry, and a recheck after an
  allowlist apply kept a container whose recorded digest the new allowlist
  refuses when it could not measure the file again.
- An allowlist refuses a declaration that binds a role and carries an
  `fsVerityFile` rule: the enforcer decides a role before it can measure the
  file. A served document drops such a component set.
- The Trust Authority KMS client now applies the shared 5-minute `NotBefore`
  clock-skew allowance when validating the pinned KMS TLS certificate, while
  continuing to reject expired certificates immediately.
- Webhook-injected platform containers on node-CVM pods (`c8s-mesh`,
  `c8s-cert`, `c8s-cert-wait`, `c8s-secret`, and `c8s-volume`) now declare
  default CPU and memory requests and limits (`c8s-mesh`: `10m`/`32Mi`
  requests, `500m`/`256Mi` limits; other injected containers: `10m`/`32Mi`
  requests, `100m`/`128Mi` limits), so injected sidecars no longer block
  pod-level `Resource` HPA or namespace `ResourceQuota` without a `LimitRange`.
  Pod CVM pods leave their guest-injected `c8s-mesh` endpoint resources unset
  because the Pod CVM provider sizes each VM.
- A Trust Authority replica refuses a genesis, a handoff, and a chain from the
  store or a peer in which the operator keys name a measured Pod launch key.
  Before, it refused only an `operator-keys` entry submitted to it.
  [docs/ta-ha.md](docs/ta-ha.md#failures) describes what a replica does then.
- Trust Authority creates or releases no secret for a workload whose grant
  ended while the request was being answered: an allowlist write removed it,
  or a component set it was decided under reached its retirement deadline.
  Before, a create could pass its last check, land after that write, and
  answer 201, and a request was decided as of its start however long its
  answer took. Such a request now answers 503, and a create leaves the path
  empty.

## [0.140.0] - 2026-12-12

### Changed
- A `feat` or `fix` merge to `main` no longer releases a version. A maintainer
  cuts each release by merging the pull request the prepare release workflow
  opens, as
  [docs/releases.md](docs/releases.md#cut-a-release) describes. Release
  artifacts, tags and signer identity are unchanged.

### Removed
- The beta release channel. No `vX.Y.Z-beta.N` prerelease is published any
  more, and the `beta` branch is retired. Published betas stay verifiable as
  [docs/releases.md](docs/releases.md#beta-releases) describes.

[Unreleased]: https://github.com/confidential-dot-ai/confidential-kubernetes/compare/v0.145.0...HEAD
[0.145.0]: https://github.com/confidential-dot-ai/confidential-kubernetes/compare/v0.144.0...v0.145.0
[0.144.0]: https://github.com/confidential-dot-ai/confidential-kubernetes/compare/v0.143.0...v0.144.0
[0.143.0]: https://github.com/confidential-dot-ai/confidential-kubernetes/compare/v0.142.0...v0.143.0
[0.142.0]: https://github.com/confidential-dot-ai/confidential-kubernetes/compare/v0.141.0...v0.142.0
[0.140.0]: https://github.com/confidential-dot-ai/confidential-kubernetes/compare/v0.139.5...v0.140.0
