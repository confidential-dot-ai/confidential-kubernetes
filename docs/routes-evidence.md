# Route evidence

A client learns which route manifest the router applied, by digest, from the
router's own attested handshake, and a bound session then routes by that
manifest alone.

Guarantee:
[Routes are what the operator signed](guarantees.md#routes-are-what-the-operator-signed),
[Anyone can verify it](guarantees.md#anyone-can-verify-it).

The router's `ta-attest` sidecar binds the digest of the route manifest it
routes by into the evidence of both attested handshakes — attest-pq, which runs
an X-Wing key exchange so a client can over-encrypt its requests inside ordinary
TLS, and attest-lb, which binds the exact serving leaf of the connection a
client is already on — so a verifier learns which manifest the router applied
when it admitted the session. Attestation authenticates it; backend TLS
authenticates the destinations it names. The operator side is
[operator.md](operator.md#route-manifest), the checks [verify.md](verify.md).

## What the evidence proves

Four changes a control plane without an operator key can attempt, and what
catches each:

- **Manifest tampering.** The router refuses a manifest whose write token does
  not verify and keeps its last valid one. The evidence then binds that older
  manifest, so a client pinning the new digest fails, while a client checking
  the operator keys accepts it unless its floor refuses the revision.
- **Endpoint substitution.** Repointing DNS or a Service changes no manifest
  byte, so attestation still succeeds. The router's backend check rejects the
  substitute: a workload backend must present a leaf carrying the manifest's
  workload name, whatever address the name resolved to.
- **Policy redefinition.** An allowlist write can redefine an entry, so a pod
  running other code earns the same workload name. The router takes a workload
  backend only under the allowlist digest stamped on its own leaf — the policy
  snapshot that named the match ([armtls.md](armtls.md#matched-workload)) — and
  the evidence binds the stamped leaf that carries it. When `--expected-workload`
  is set on `ta-attest` (the default in the worker chart, worker floor template,
  and node-image render, and in the cloud chart when the router allowlist entry
  is seeded), an absent, malformed, or differently named matched-workload stamp
  is refused with 503 `binding_unavailable` before any handshake, router-key
  issuance, or evidence minting. Only when `--expected-workload` is unset does
  an unstamped router leaf bind no policy digest and check the workload name
  alone; a client pinning the digest sees the stamp missing and fails closed. A write takes
  effect on nodes only after router certificates have rolled over under it
  ([allowlist-and-capabilities.md](allowlist-and-capabilities.md#refresh-and-anti-rollback)),
  so requests held to the old digest get `router_digest_changed` before any
  node runs code it admits. Requests in flight or queued at that moment can
  still reach the new code.
- **Post-handshake update.** A manifest applied after the handshake, or a
  router leaf renewed under another allowlist digest, routes no request the
  client did not verify it for — [Session binding](#session-binding).

An address backend is not attested: the router sends the decrypted request and
`X-C8s-Exporter` to any host the operator names, under ordinary TLS. A client
that needs TEE-only routing pins `routeDigests` of a manifest it has read and
that holds workload backends only.

## Session binding

A handshake binds the route digest it reported and the router's own allowlist
digest (empty only when `--expected-workload` is unset and the router's leaf
carries no stamp) — attest-pq by its
session id, attest-lb by the public connection the front door names in
`X-C8s-Connection`. An attest-lb connection routes by those two and nothing
else; an attest-pq request routes by them unless its session is following and
it names others. A handshake that
reaches `ta-attest` without that header binds nothing.

`ta-attest` then refuses that session's requests with 503 rather than forward
them: `route_digest_changed` once another manifest is applied,
`router_digest_changed` once the router's leaf renewed under another allowlist
digest, and `binding_expired` once an attest-lb connection has carried no
request for two minutes. An attest-lb connection keeps answering 503 and its
client attests again. An attest-pq refusal is sealed and carries what changed.
A strict session, the default, ends with that refusal: its next request gets
401 `channel_error` and its client attests again. A following session stays,
and its requests may name the digests they hold to
([Continue across a change](#continue-across-a-change)). Each bound request reads the published
router credential before forwarding, including when reusing a backend connection.
An unreadable credential blocks forwarding with 502 while retaining the binding;
an attest-pq request receives that 502 inside its sealed response. The check
runs as a request is admitted, so a response already streaming runs to its end.

Each nginx worker keeps up to 16 idle HTTP/1.1 connections to the local
routing listener for up to five seconds. The listener closes idle connections
after 15 seconds. Requests from different clients can share a local connection
in sequence. For each request, nginx replaces `X-C8s-Connection` with the
public connection's identifier. The listener uses that identifier for the
binding and selects the backend for each request.

The listener keeps up to 64 idle connections per static workload pool and
32 per agent or address pool. Pinned and unpinned workload requests use
separate pools. All backend pools close idle connections after one second.
Use a longer keep-alive timeout on the backend to reduce the risk of it
closing a reused connection as the router starts a streamed upload.

A client that attests on one connection and forwards on others can send
`X-C8s-Expect-Allowlist: <hex>`, the allowlist digest of the router stamp it
verified. The routing listener reads the published router credential and, unless
its stamp carries exactly that digest, answers 503 `router_digest_changed`
without forwarding; a malformed value or an unstamped router never matches.
For a workload backend, the request uses only a connection made under that digest;
a renewal under another digest before its dial gets 503 `router_digest_changed`.
The header is dropped before forwarding, and a request without it is unaffected.
The client drops its verdict and attests again. To keep requests from being
forwarded under an allowlist you did not verify, use a bound session or the header;
verifying the front-door certificate on a plain TLS connection pins nothing.

Such a client can also send `X-C8s-Expect-Route: <hex>`, the route digest it
verified. Unless that is the digest of the manifest the routing listener applies,
the listener answers 503 `route_digest_changed` without forwarding; a malformed
value never matches. This check runs before the allowlist one and reads nothing.
The header is dropped before forwarding, and a request without it is unaffected.

The worker can [extend idle connection reuse](launch-configuration.md#backend-connection-reuse)
to 10 seconds for selected static workloads. Reuse still requires the same
backend and policy binding. The idle timeout does not limit active streams.

A renewal of the router's certificate reaches new connections only: nginx
reads it on each TLS handshake and resumes no TLS session. A handshake on an
attest-lb connection that is already bound attests the serving leaf that
connection presents, the one its binding was attested with.

A handshake is refused with 503 `routes_unavailable` before the first manifest
is applied, `routes_stale` once the applied one is older than its
`maxAgeSeconds` without a refresh, and `sessions_busy` while a replica, or this
client's share of it, is at its attest-lb binding capacity; all three are worth
retrying. Route staleness refuses new handshakes and router-key requests; a live
session keeps routing by its bound manifest until `--session-max-age`.
`binding_unavailable` means the router's leaf is renewing, its stamp does not
parse, or (when `--expected-workload` is set) its leaf lacks a matched-workload
stamp for that workload — no handshake or key request succeeds until a properly
stamped leaf is published.

A routed request is refused with the bare code as a plain-text body. The
handshake endpoints, and the tunnel endpoint for a request that did not
authenticate, return the JSON error envelope, except for a rate-limit 429
(plain text) and errors nginx answers itself, such as 413, 500, 502 and 504
(its own page). When the body is not the envelope, act on the status. A tunnel
answer with 200 and `application/octet-stream` is sealed: open it to learn
whether it is a refusal ([the tunnel's answers](#the-attest-pq-tunnel)).

## The attest-pq tunnel

An attest-pq handshake derives two session secrets from the X-Wing shared
secret, with the transcript as the HKDF salt: a request secret, and the
exporter the router forwards to backends as `X-C8s-Exporter`. A holder is
anyone with the session ID and the request secret. The client that ran the
handshake may hand both to other senders, such as stateless workers behind a
router that attests once. Every holder can read and forge all of the session's
traffic, and the router cannot tell holders apart, so share a session only
with senders you trust as yourself. Backends must not use network position or
CORS as authorization for tunnel traffic.

A holder sends each request to `POST /.well-known/c8s/tunnel` with the session
ID in `X-C8s-Session` and `Content-Type: application/octet-stream`. A request
carries a fresh random request ID and the holder's clock in whole seconds, and
is sealed under a key derived from the request secret, that ID and that
timestamp. Its plaintext is a CBOR map: `method` and `path` (text), `headers`
(`[name, value]` pairs of text), `body` (bytes), and the optional
`expect_route` and `expect_router`, which only a following session uses
([Continue across a change](#continue-across-a-change)). A map that repeats a
key or gives one of these members another type is refused; members the router
does not know are ignored. The router forwards the sealed headers to the
backend except hop-by-hop fields, `Content-Length`, `X-C8s-Session`,
`X-C8s-Connection`, `Forwarded`, `X-Real-IP`, `X-Forwarded-For`,
`X-Forwarded-Proto` and, as nginx does, every name with an underscore. The sealed `Host` becomes the
backend request's host, and `Content-Length` is that of the sealed body. The
backend gets `X-Real-IP`, `X-Forwarded-For` and `X-Forwarded-Proto` as nginx
set them on the tunnel request, and `X-C8s-Exporter` from the router.

A replica relaying a request to its owner first checks the declared size and
its own in-flight bounds. The owner checks a request in this order: it names a
live session on this replica, or this replica's
[router key](#send-without-a-session-the-router-key); the tunnel's in-flight
bounds; its size; it
authenticates; its
plaintext is well formed; its replay check, which accepts it; the digests it
holds to. A request refused before it authenticates gets an unsealed JSON
error. From then on every answer is sealed under the request's response key
with HTTP 200, a refusal included, so the host in between can neither forge a
refusal nor make a holder believe a request was refused.

The replay check refuses, in this order, a request ID the session accepted
before (`request_replayed`), a timestamp 120 seconds or more behind the newest
the session accepted (`request_expired`), a timestamp more than 60 seconds
ahead of the router's clock (`clock_skew`), and a request that would take the
session past the request IDs it may remember (`tunnel_busy`). Holders share no
counter, but their clocks should agree with each other and with the router's
within those bounds. A refused request changes nothing. An accepted one is
recorded before it is routed, and no later failure undoes that.

A request is one sealed record: the router forwards it only once all of it has
arrived, so requests do not stream. The response streams. The router seals the
backend's status and headers as the first frame, then each piece of the body as
the backend sends it, and marks the last frame final. Frames are not padded:
their sizes show anyone on the path how much the backend sent at a time, such
as each server-sent event's length. A response that ends
without a final frame was cut short, by the backend, the connection, or the
router itself (once `--backend-timeout` passes, even while data flows, or once
the reader stalls for `--tunnel-io-timeout`), and the holder reports it as
truncated even after it delivered earlier bytes. Server-sent events pass
through as they are sent. The tunnel drops response trailers. A backend head
too large for one frame, or whose status is outside 100 to 999, is sealed as
the router's own 502 `backend error`.

A session lives in the memory of the router replica that ran its handshake,
its owner. Only an accepted request restarts its idle timeout; its maximum age
counts from the handshake. The attest-pq bundle states both, in seconds, as
`session_idle_ttl` and `session_max_age`. A holder that received the session
from another sees neither the handshake nor the other holders' requests: it
discards the session at most `session_max_age` after it received it, and a 401
`channel_error` before then is the session's normal end. Once it ended, a
request gets 401
`channel_error` and the holder attests again. A session also ends when its
owner stops. A replica that remembers as many request IDs as it
may admits a client under its share by ending one session of the client that
holds the most: the one remembering the most IDs. A share is never less than
one session's full window, so a client's one session is never ended for
another client; that session's holders get 401 `channel_error` on their next
request, and the refused newcomer gets `tunnel_busy`. One session's rate is
bounded; a sender that needs more holds several sessions.

Unsealed errors, for a request that did not authenticate:

| Status and code | Meaning |
|---|---|
| 401 `channel_error` | No live session or router key on any replica, its owner has not answered for 30 s, or its owner's mesh leaf names another workload than the answering replica's, as during a rollout that changes the router: attest again. |
| 400 `channel_error` | The request fails authentication. |
| 413 | The request is over 8 MiB. nginx refuses it with its own page, without the JSON envelope, whether or not it declares its length: act on the status. |
| 429 | The client's rate is spent (by default 2000 requests a second, bursts of 4000: `ta-attest --client-rate`, `--client-burst`), with a plain-text body; or the session's (by default 2000 a second, bursts of 4000: `--session-rate`, `--session-burst`), with the JSON envelope's `too_many_requests`. The session's rate is charged only once the request authenticates, so a caller without the session's keys cannot spend it; a session's holders may send from many addresses, so its rate may exceed one address's; the request is still not recorded. A key request belongs to no session: it draws on its client's rate alone. Says nothing about whether the request was accepted: back off, then send the same sealed bytes again, which get `request_replayed` if the router had accepted them, or seal it again only if repeating it is safe. |
| 502 `relay_failed` | The connection to the session's owner broke after the relaying replica began sending the request and before the answer began. The request may have run: seal it again under a new request ID only if repeating it is safe. |
| 503 `tunnel_busy` | The session's owner cannot be reached, or its tag is not known yet because a replica or the replica lookup has failed to answer for less than 30 s; or the client address has its tunnel requests open (512 by default: the worker document's `router.maxTunnelConnectionsPerClient`, the cloud chart's `router.tunnel.maxConnectionsPerClient`), a streamed response holding its slot until it ends; or the replica's tunnel budget, or one client's share of it (a quarter, but at least one full-size request), is spent. Says nothing about whether the request was accepted: back off, then send the same sealed bytes again, which get `request_replayed` if the router had accepted them, or seal it again only if repeating it is safe. |

### Sealed refusals

A refusal is a sealed response of one frame, frame 0 marked final, whose CBOR
map has `status` and `error` (the code) and no `headers`. No other sealed
response has `error`: a backend's answer, and the 400, 404 and 502 the router
seals itself when it cannot route a request, keep the response form.

| `status` | `error` | Extra members | Meaning |
|---|---|---|---|
| 400 | `channel_error` | | The plaintext is not a well-formed request, it names digests on a strict session, or it is a key request that does not name both a route digest and a router digest. |
| 401 | `channel_error` | | The session ended after the request authenticated: attest again. |
| 400 | `request_replayed` | | An earlier copy of this request was accepted; its response is lost. |
| 400 | `request_expired` | | The timestamp trails the window. Says nothing about an earlier copy. |
| 400 | `clock_skew` | `time`: the router's clock in Unix seconds, for a key request the key's | The timestamp leads that clock. |
| 503 | `tunnel_busy` | | The session, or the router key, remembers as many request IDs as it may (for the key, at most 4 194 304: see [the router key](#send-without-a-session-the-router-key)); or the replica does, and the session's client holds its share of them or no other client holds more than its share. Back off and retry. |
| 503 | `route_digest_changed` | `route_digest`: the applied route digest | The request holds to another route digest. A following session stays; a strict one has ended; a key request ends nothing. |
| 503 | `router_digest_changed` | `ta_cert_pem`: the router's mesh leaf and mesh CA, as in the bundle | The request holds to another router digest. A following session stays; a strict one has ended; a key request ends nothing. |

### What a holder concludes

- An answer that is not sealed says nothing about whether the request was
  accepted.
- To repeat a request that must not run twice, send the same sealed bytes
  again; never seal it again. The repeat gets the response, `request_replayed`
  (an earlier copy was accepted and its response is lost), or `request_expired`
  (which says nothing about an earlier copy).
- A request sealed again is a new request, and the earlier one can still be
  delivered. After a digest refusal the earlier request is recorded and will
  not be routed, so sealing it again is safe, except for a request HTTP lets
  the router resend (GET, HEAD, OPTIONS, TRACE, or one with an
  `Idempotency-Key` or `X-Idempotency-Key` header): that one may have reached
  the backend once before the refusal. After anything else, seal again only
  when the request may run twice.
- On `clock_skew` a holder may correct its timestamps by `time`.
- 401 `channel_error`, sealed or not, ends the session for the holder. A
  digest refusal ends a strict session and not a following one.

### Continue across a change

Only a following session continues across a change. A client asks for one
with `"follow_digests": true` in the attest-pq request body; any value other
than `true` or `false` gets 400 `invalid_request`. The bundle of a following
session carries `"follow_digests": true`, and its request secret is derived
under its own label, so a host that adds or removes the member in transit
leaves no request authenticating. The client derives the kind it asked for,
never the one the bundle states. A session without the member is strict: the
router routes its requests by the digests the handshake bound, refuses with a
sealed 400 `channel_error` a request that names any, and ends the session with
its first digest refusal.

On a following session, a request without `expect_route` holds to the route
digest its session bound at the handshake; with it, to any of the 1 to 8 digests (32 bytes each) it lists.
`expect_router` does the same for the router digest, the allowlist digest of
the router's stamp: 1 to 8 byte strings, an empty one naming a router without
a stamp. A router whose stamp does not parse matches no digest a request
names. The router compares the route digest first, without reading
credentials, then reads its published credential and compares the router
digest. Before it refuses, it retires the workload-backend connections of a
replaced router digest, and it sends a request to a workload backend only over
a connection established under the router digest the request holds to. A leaf
renewed under the same digest retires no connection, and address backends
keep one pool across router digests, so their connections can outlive a
renewal. A busy pooled backend connection lives at most until the first to
expire of the router leaf it presented (at most 6 h) and the workload backend
leaf it accepted. An upgraded connection leaves its pool, so neither leaf bounds it.
A mesh CA rotation retires every pool at the next poll, or at an earlier bound
request's credential read: leaves the old CA signed stay valid until they
expire, and each pooled connection is already bounded by them. A renewal between the check and the dial routes the request again
under the new digest if the request names it.

A holder names only digests it, or the client it got the session from,
verified: a route digest as at the handshake (a pinned digest, or the
published manifest under pinned operator keys), and a router digest from the
stamp on a refusal's `ta_cert_pem` exactly as from the bundle's. After a
digest refusal the holder verifies the new value, then names it in its next
requests on the same session.

To change routes or the allowlist with no refusal on following sessions:

1. Publish the next manifest or allowlist before it applies.
2. Have clients verify it and name both the current and the next digest.
3. Apply it.

To undo a change, follow the same steps with the earlier content. A manifest
needs a revision above the one it replaces, so its digest is new; an allowlist
written again has its earlier digest.

For routes, write the next manifest with a future `notBefore`: routers stage
it until then, and clients read it from the Trust Authority with
`c8s routes show`. An allowlist write reaches the router's stamp within one
router certificate lifetime (`--router-cert-ttl`), so the operator gives
clients the next allowlist digest, the SHA-256 of its canonical bytes, out of
band before the write.

The wire format is the [`pkg/overenc`](../pkg/overenc/) package's, pinned by
its golden vectors under `testdata/`. A client built for the earlier record
layer gets 400 `channel_error` on every tunnel request and needs the matching
c8s-verify-js release.

### Send without a session: the router key

A session's holders share its request secret, so a fleet of stateless senders
that reads a session from a store gives whoever reads the store all of the
session's traffic. A router key lets the store hold only public values.

Each router replica generates an X-Wing key pair, its router key, when it
starts. The key ID is the replica's tag followed by 12 random bytes, the shape
of a session ID, and never equals one. The decapsulation key stays in the
replica's memory, is never logged, sent or written, and is dropped when the
replica stops. The key lasts until the replica restarts; nothing else replaces
it.

To get the key, a client adds `"router_key": true` to its attest-pq request
body. Any value other than `true` or `false` gets 400 `invalid_request`. The
handshake's transcript, and so its report data, then also commits the key
([Transcripts](#transcripts)); the handshake still admits a session. The bundle
carries `router_key`, an object of three unpadded base64url members:

| Member | Content |
|---|---|
| `key_id` | The key ID, 16 bytes. |
| `xwing_ek` | The encapsulation key, 1216 bytes. |
| `proof` | The mesh leaf's ECDSA-SHA384 signature over the key statement, encoded as the signature of `identity_proof`. |

The key statement is SHA-384 over four fields, each preceded by its length as 4
big-endian bytes: `c8s/router-key/v1`, the key ID, the encapsulation key, and
the handshake's transcript hash. The client checks both sizes and recomputes
the transcript with the bundle's key ID and encapsulation key, so the evidence
and `identity_proof` verify only for the key the bundle carries. It then
recomputes the statement from that transcript and verifies `proof` with the
leaf it verified `identity_proof` with. A client uses a `router_key` only when
it asked for one.

The client then publishes a key record: the key ID, the encapsulation key, the
route digests and router digests it verified, and an expiry. Make the expiry no
later than one hour after the handshake; the bundle's lifetimes bind nothing
here, and the router enforces no lifetime on its key. The store of a key record
needs integrity, not secrecy: a party that can change a record can put its own
key in it and then read and answer the senders' requests.

A sender seals each request to the key with a fresh X-Wing encapsulation. Both
ends derive the request secret with HKDF-SHA256 from the shared secret, salted
with the key ID followed by the X-Wing ciphertext, under the label
`c8s-verify/v2/request-key`, and the exporter under the session's exporter
label. From there a key request is a session's request with the key ID in place
of the session ID: in `X-C8s-Session`, in the keys and in the associated data.
Its body is the X-Wing ciphertext (1120 bytes) followed by the request ID, the
timestamp and the frame, and its response and refusals are a session's. Its
plaintext names `expect_route` and `expect_router`, the digests of the record
it was sealed under; a request that lacks either gets a sealed 400
`channel_error`. The sender drops the shared secret once it derived the request
secret, and the request secret once the response ended, unless it keeps the
sealed bytes to repeat them.

The router checks a key request as a session's, with these differences:

- Ahead of the in-flight bounds, a missing or stale manifest gets the 503 a
  handshake gets.
- A body too short for the ciphertext and a frame, or one that does not
  authenticate under the decapsulated secret, gets the unsealed 400
  `channel_error`.
- One replay window serves every sender of the key. It keeps a value derived
  from the ciphertext and the request ID, so a party that copies another
  sender's request ID cannot have that sender's request refused as a replay.
  It also refuses with `request_expired` a timestamp 120 seconds or more
  behind the key's clock, since no session lifetime bounds how late the host
  can deliver a kept request. The key's clock is the router's wall clock when
  the key was generated plus the time its monotonic clock counted since, so
  setting the wall clock back later does not reopen the window. Senders' clocks
  must agree with the key's within the replay check's bounds. The bound is in
  the replica's own time: time the host keeps the replica paused with its
  clocks stopped does not count, and a wall clock set X seconds behind when
  the key was generated lets a kept request arrive up to X + 120 seconds after
  it was sealed. While X is over 60, every request a sender seals then gets
  `clock_skew`, whose `time` is the key's clock.
- A key request belongs to no session. Only its client address's rate meters
  it, on the replica it reached and on the key's owner: by default 2000
  requests a second, bursts of 4000 (`ta-attest --client-rate`,
  `--client-burst`). One client at rate R and burst B can make the window keep
  R × 300 + B request IDs, 604 000 at the defaults. The window holds eight
  times that, but at most 4 194 304 IDs, about 256 MiB, as much as the
  replica's session replay windows together. At the defaults the window is
  that cap, which about seven clients at their full rate fill. `ta-attest`
  refuses to start with client limits under which one client could keep more
  than half the cap, 2 097 152 IDs. A full window
  refuses with the sealed 503 `tunnel_busy` and accepts no replay. Anyone can
  send key requests, so anyone can fill it: that costs liveness, never a
  replay.
- The window never lowers the highest timestamp it accepted, and the key's
  clock does not follow a wall clock corrected after the key was generated. A
  host that set the router's wall clock ahead when the key was generated keeps
  the key's clock that far ahead until the replica restarts, and the window
  can then accept a key request stamped up to 60 seconds ahead of it, which
  anyone can send. Every sender gets `request_expired` while the key's clock,
  or that timestamp, leads its own clock by 120 seconds or more: that too
  costs liveness, never a replay.
- The router routes a key request only when the applied route digest and its
  current router digest are among those the request names, compared as for a
  following session's request that names both. A digest refusal ends nothing;
  a sender names the new digest only once a client verified it and published a
  record that holds it.
- The backend gets the exporter of the request's own encapsulation in
  `X-C8s-Exporter`.

A key request reaches its replica through the relay like a session's. When
that replica has stopped, the request gets 401 `channel_error`: the sender
stops using the record, and a client attests again and publishes a new one.

The key costs forward secrecy against a session. A party that obtains a
session's request secret reads at most `session_max_age` of its traffic. A
party that obtains a router key's decapsulation key reads every key request and
response sealed to it since the replica started that it recorded or records.
A key request carries no sender identity the router authenticates, so a
backend authenticates its callers itself, for example with a credential inside
the sealed request. The router still reads the request it opens and sees the
client's network address, which it passes on to the backend as for a session.

### Relay between replicas

Any replica takes a tunnel request for any session. The session ID starts with
4 bytes, the tag its owner picked at start. A replica that does not hold the
session passes the request, still sealed, to the replica with that tag over the
mesh, and streams the owner's answer back unchanged. It relays only to a peer
whose mesh leaf names the same workload as its own, and relays nothing while
its own names none. The owner applies every
check to the relayed request as to one it received itself, so holders need no
stickiness to one replica. The relaying replica meters the request only by its
client's rate; the owner meters it by both the session's and the client's. A
413 or 429 may come from either replica.

The relay's cost grows with the number of replicas, N:

- Data plane: a relayed request takes one extra hop, never more, since only
  the owner answers it. With requests spread evenly, (N-1)/N of them take it.
  The sealed body and the streamed answer then cross two replicas, count
  against both replicas' tunnel budgets, and use a new mesh connection.
- Control plane: every 10 s each replica resolves the relay Service and asks
  every other replica for its tag, each over a new mesh connection: N(N-1)
  queries per round. A request naming a tag no known replica has starts a
  round early, at most once a second per replica. The replica reads the tag
  from the session ID before it authenticates the request, so any client can
  force those rounds. One round asks at most 64 replicas.

Both charts run one router replica by default. The worker chart runs up to three
with `router.replicas`, and its rolling update of a single router
(`router.rollingUpdate` or `router.nodePorts`) adds one surge pod while it runs.
So at most three replicas relay. A chart test enforces these bounds.

A relaying replica holds none of the session's secrets: it can drop, delay or
misdirect a request, but cannot read or change it. Any mesh member that reaches
a router pod's relay port can submit sealed requests under any client address.
That address decides which client's limits the request counts against, and it
reaches the backend in `X-Real-IP` and `X-Forwarded-For`: client address
headers are metadata the host can forge on any path. The sealed request itself
stays protected.

### ACME challenges between replicas

A CA validates a public name over plain HTTP, and its request reaches any router
pod, while only the pod that ordered the certificate holds the token. In `acme`
mode a replica that lacks a token, or whose `acme` sidecar is not up to answer,
asks every other replica for it over the relay port, one round of at most 64
replicas within 5 s, and answers 404 when none holds it. Anyone can send such a
token, so a replica runs at most 16 rounds at once and answers 503 past that. A
flood of unknown tokens can therefore refuse a CA's validation and delay a
certificate: the pod tries again each minute, and one that has a certificate
keeps serving it. The bound is on the rounds a replica starts. A replica that is
asked has none of its own: each round costs it one loopback request to its
`acme` sidecar, and it asks no further replica. Only mesh members reach the
relay port.

Unlike a tunnel request, a challenge goes to any mesh member the relay Service
names, whatever its workload: during a roll to another release the new pod has
another workload name, and needs its certificate before it is Ready. The answer
needs no trust in the member that gave it. It is public, and a replica checks
only its form: the token asked for, a dot and a 32-byte base64url thumbprint.
Whether the thumbprint is that of the account that ordered is the CA's to
check, so a member that answers first with another one makes that validation
fail, and no more. A member that places an order of
its own could have its token answered here and obtain a certificate for the
name, as the host can already, since it controls DNS and port 80; a client that
needs more checks the router's attestation.

## The route digest

The route digest is the SHA-256 of the manifest bytes as stored on the Trust Authority.
`c8s routes show` and `c8s routes digest FILE` print it as 64 lowercase hex
characters, the form `c8s verify --route-digest` takes.

## Transcripts

Each transcript is SHA-384 over length-prefixed fields, where `LP(x)` is the
4-byte big-endian length of `x` followed by `x`. The route digest is the last
field of attest-lb, and of attest-pq unless the request asks for the router
key.

attest-pq, binding id `c8s/attest-pq/v1`:

```text
SHA-384( LP("c8s-verify/v1") || LP(mode) || LP(SHA-256(mesh_CA_DER)) ||
         LP(SHA-256(mesh_leaf_DER)) || LP(xwing_ek) || LP(xwing_ct) ||
         LP(session_id) || LP(nonce) || LP(route_digest) )
```

When the request asks for the router key, three fields follow the route
digest:

```text
... || LP(route_digest) || LP("c8s/router-key-commit/v1") ||
       LP(key_id) || LP(router_xwing_ek) )
```

`key_id` is the router key's 16-byte ID and `router_xwing_ek` its 1216-byte
encapsulation key, the bytes the key statement commits. A request without
`router_key` keeps the nine fields above.

attest-lb, binding id `c8s/attest-lb/v1`:

```text
SHA-384( LP("c8s/attest-lb/v1") || LP(mode) || LP(nonce) ||
         LP(SHA-256(serving_leaf_DER)) || LP(SHA-256(mesh_leaf_DER)) ||
         LP(SHA-256(mesh_CA_DER)) || LP(route_digest) )
```

- `route_digest` is exactly 32 bytes; any other length is refused, an empty one
  included.
- `xwing_ek` and `xwing_ct` are the client's X-Wing encapsulation key and the
  router's ciphertext; X-Wing is the post-quantum KEM attest-pq uses.
- `mode` is the front-door mode the router committed to
  ([operator.md](operator.md)). The attest-pq domain string `c8s-verify/v1` is
  shared with the exporter's HKDF label, and the attest-pq transcript is also
  the HKDF salt ([The attest-pq tunnel](#the-attest-pq-tunnel)).
- There is no negotiation. The bundle's `version` carries the binding id, and a
  client rejects any other value.
- The bundle also carries `route_digest` in hex. A client may recompute the
  transcript with it, since a forged value fails verification, but that proves
  only which manifest the router applied: `report_data` alone binds the
  digest. To require a particular manifest, a client pins its digest or
  verifies the published one, and `c8s verify` requires one of the two.

The golden vectors in `pkg/overenc/testdata/` pin both layouts; they are the
contract an independent implementation is checked against.

## Publication

With `router.routePublication.enabled: true` (default `false`, and set by
`c8s node-image render` for baked nodes) the router serves the applied signed
manifest at `GET /.well-known/c8s/routes`, byte for byte the TA `GET /routes`
envelope and with `Cache-Control: no-store`:

```json
{"manifest": "<standard padded base64 of the manifest bytes>", "token": "<write token>"}
```

The path answers 404 when publication is off and before the first apply. A
manifest that has gone stale — the
`routes_stale` state above, where no poll has succeeded within `maxAgeSeconds` —
is still the applied manifest, so it is still published and still routes.
Publication is off by default because the manifest names hosts, backends and
workload names; without it, clients pin the digest. A baked node always
publishes, so keep private names out of its manifest.

An independent verifier checks the envelope in this order: the token is a JWS
whose algorithm matches the operator key's curve; it carries `iat` and `exp`
with a lifetime inside five minutes; `htm` is `PUT` and `htu` is `/routes` (and
when `cluster` is present, Trust Authority requires it to match its own cluster
ID); its
payload body hash claim `pbh` is the unpadded base64url SHA-256 of the decoded
manifest bytes; and the bytes satisfy the manifest schema. The token authorized
a write, and the TA checked its time claims then, so do not reject a publication on
`exp`, `nbf`, or `iat` when reading the token back. Do not check time on the
manifest either: `notBefore` gates when the router applies it, and freshness is
the router's own state since its last successful fetch, which a client cannot
see. Admission of the attested handshake is the freshness check.

A published-chain verdict shows that a replica held that head when it issued
evidence. A replica cut off from new entries keeps issuing fresh evidence at its
old head, so pin a chain floor.
