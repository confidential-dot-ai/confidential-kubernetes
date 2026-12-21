// Package taattest implements the router attestation + over-encryption sidecar:
// the *dynamic* client-facing endpoints of the c8s-verify protocol. The
// router nginx front-end terminates public TLS, serves the static Trust Authority/mesh-CA
// certs, and reverse-proxies the two explicit attestation endpoints
// (attest-pq, attest-lb) and the over-encrypted application paths to this
// sidecar on loopback. attest-pq lets an out-of-cluster JavaScript client
// verify that the LB is a genuine, Trust Authority-issued, TEE-attested endpoint and —
// in the same round trip — establish a post-quantum over-encrypted channel
// that terminates inside the LB's enclave, independent of whatever TLS
// terminator sits in front of it. attest-lb binds fresh evidence to the exact
// serving leaf for native clients that ride ordinary nginx TLS instead. See
// c8s-verify-js/PROTOCOL.md.
package taattest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/time/rate"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/server"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const wellKnownPrefix = "/.well-known/c8s"

// nonceBytes is the exact client nonce length both attestation endpoints
// require: the transcripts frame a 32-byte nonce and anything else is refused
// rather than truncated or padded.
const nonceBytes = 32

// sessionHeader names the session a tunnel request rides.
const sessionHeader = "X-C8s-Session"

// Bounds on the unauthenticated endpoints: what one client may hold, and what
// the process holds across all of them.
const (
	// Session establishment: one attestation report, one X-Wing encapsulation
	// and one session per request. Defaults for --establish-rate and
	// --establish-burst.
	defaultEstablishRate  = 50 // requests per second per client
	defaultEstablishBurst = 100
	// One established session's application traffic, charged to the session
	// once a request authenticates. Its holders may send from many
	// addresses, so it may exceed one client's rate. Defaults for
	// --session-rate and --session-burst.
	defaultSessionRate  = 2000
	defaultSessionBurst = 4000
	// Tunnel traffic across all of a client's sessions, charged to the client
	// on top of its per-session budget. A client is an address, and one
	// address may front many callers: a CDN or serverless platform sends a
	// whole tenant's traffic from a few shared egress addresses. Defaults for
	// --client-rate and --client-burst.
	defaultClientRate  = 2000
	defaultClientBurst = 4000

	// A full limiter evicts its least recently seen bucket for a new key, so
	// the map size is how many callers it meters at once. clientBuckets
	// covers the distinct clients a front door sees inside one idle timeout.
	// The session limiter carries one bucket per session; its map holds the
	// whole session store with room for the buckets ended sessions leave
	// until they go idle.
	clientBuckets        = 1 << 16
	sessionBuckets       = maxSessions + clientBuckets
	limiterEvictInterval = time.Minute
	limiterIdleTimeout   = 5 * time.Minute

	// One client may hold a sixteenth of the store: a public address fronts
	// a whole CGNAT or corporate egress, so the per-client tier is sized for
	// the crowd behind one address. The global tier is the memory ceiling.
	maxSessionsPerClient = 512
	maxSessions          = 8192
	// minShare is the floor under a client's fair share of either store. It is
	// what stops an attacker setting the share by the number of addresses it
	// buys: below this many entries a client is never taken from, however many
	// clients hold the rest.
	minShare = 8

	// sweepInterval paces the background eviction of idle and over-age
	// sessions. Both conditions are also checked on use.
	sweepInterval = 10 * time.Second
	// lbBindingIdle is how long an attest-lb binding stays live after the
	// last request on its connection; it exceeds nginx's keepalive_timeout.
	lbBindingIdle = 2 * time.Minute
	// lbBindingLife is when a lapsed binding is dropped. It exceeds the
	// longest the router's nginx keeps a connection silent between requests
	// (keepalive_timeout, client_header_timeout, send_timeout), so nginx has
	// closed the connection by then.
	lbBindingLife = 5 * time.Minute
	// maxLBBindings and maxLBBindingsPerClient bound the attest-lb bindings in
	// all and per client.
	maxLBBindings          = 1 << 16
	maxLBBindingsPerClient = maxSessionsPerClient
	// maxConnectionIDBytes bounds the identifier nginx assigns
	// ($nginx_start.$pid.$connection), so a caller bypassing nginx cannot grow
	// the store.
	maxConnectionIDBytes = 64
	// maxServedLeaves bounds the serving leaves kept for connections opened
	// before a renewal: one per renewal a connection may outlive.
	maxServedLeaves = 8

	// shutdownGrace bounds the wait for in-flight requests at shutdown.
	shutdownGrace = 5 * time.Second
	// defaultSessionMaxAge is the absolute session lifetime: however busy a
	// session is, its keys retire after this long and the client re-attests.
	// The idle TTL alone would let whoever keeps records flowing keep one key
	// alive indefinitely.
	defaultSessionMaxAge = 5 * time.Hour
	// maxSessionMaxAge bounds --session-max-age, and so how long a holder
	// keeps a request secret.
	maxSessionMaxAge = 24 * time.Hour
	// defaultTunnelIOTimeout is how long a tunnel upload or download may
	// make no progress.
	defaultTunnelIOTimeout = 30 * time.Second
	// tunnelWriteChunk is the piece of a sealed frame written under one
	// write deadline.
	tunnelWriteChunk = 16 << 10
	// tunnelReadBytes is the most of a backend body one read takes, and so
	// the most one body frame carries.
	tunnelReadBytes = 32 << 10
	// tunnelBodyLimit bounds one sealed tunnel request record.
	tunnelBodyLimit = routing.MaxTunnelRecordBytes
	// attestBodyLimit bounds the attest-pq request body: a nonce and an X-Wing
	// encapsulation key in JSON is well under 8 KiB.
	attestBodyLimit = 8 << 10
	// readyzCacheTTL bounds how stale a readiness answer may be. The check
	// reads and parses the whole mesh identity, and the conditions it reports
	// change on the scale of a certificate renewal.
	readyzCacheTTL = time.Second
)

var (
	errSessionInUse = errors.New("a session already holds this id")
	errSessionsFull = errors.New("too many sessions are open for this client")
	errStoreFull    = errors.New("the server is at capacity; retry shortly")
)

// Router is the one route state the attested endpoints share, so the digest
// a handshake binds is that of the manifest its tunnel routes by (A5, E2).
// *routing.Proxy implements it.
//
// Session gates a new attested session (A2, F2) and returns the manifest whose
// digest it binds (E1). Current is the applied manifest the publication serves.
// SyncRouterDigest returns the router digest bound sessions are checked
// against, rereading the router's credential first when it differs from leaf.
// Acquire reserves tunnel budget for a record of recordBytes from client.
// Forward routes a request decrypted from the tunnel of a session bound to
// bound; outer is the tunnel request itself. A *routing.BindingChangedError
// is sealed as a refusal and leaves the session as it is; any other error is
// sealed as 502. The caller closes the response body.
type Router interface {
	Session() (*routing.Applied, error)
	Current() *routing.Applied
	SyncRouterDigest(leaf string) (string, error)
	Acquire(client string, recordBytes int64) (release func(), ok bool)
	Forward(outer *http.Request, req types.TunnelRequest, bound routing.Binding) (routing.TunnelResponse, error)
}

// Config configures the sidecar server.
type Config struct {
	Logger   *slog.Logger
	Evidence EvidenceProvider
	// FrontDoorMode says which credential terminates public TLS in front of
	// this sidecar. Both endpoints commit it into their report_data
	// transcripts; anything but ta or acme — including an unset mode —
	// refuses attest-lb, so a misconfiguration can never serve a transport
	// binding for a host-visible key.
	FrontDoorMode types.FrontDoorMode
	// ServingCertFile is the path to the LB serving-leaf PEM (the cert nginx
	// presents on the wire). Only acme front-door mode reads it: GET
	// .../attest-lb binds report_data to this exact leaf DER, refused outside
	// its validity window, plus the mesh identity. A ta front door serves the
	// mesh identity leaf, which attest-lb binds directly. Re-read per request
	// so a renewal is picked up without restarting the sidecar.
	ServingCertFile string
	// MeshIdentity* are the TEE-held mesh leaf, matching private key, and CA
	// bundle whose possession both attestation endpoints prove. They are
	// deliberately separate from ServingCertFile, which may name a
	// host-visible public TLS credential. All three files are re-read for
	// each attestation request.
	MeshIdentityCertFile string
	MeshIdentityKeyFile  string
	MeshIdentityCAFile   string
	// ExpectedWorkload gates /readyz, attest-pq and attest-lb on the installed
	// mesh identity leaf carrying a matched-workload stamp with this exact name.
	// Empty keeps /readyz unconditionally 200 and permits an unstamped leaf.
	ExpectedWorkload string
	// MeasuredPoliciesFile is the node's journal of allowlist policies
	// extended into RTMR[3] (armtls.NodeJournal). Both bundles carry it,
	// read after the evidence; empty omits it.
	MeasuredPoliciesFile string
	// Routes gates attested sessions, routes the tunnel and serves the route
	// publication. Required.
	Routes Router
	// Bindings records attest-lb handshakes; the routing listener must read
	// the same store. Required.
	Bindings *Bindings
	// PublishRoutes serves the applied signed manifest at
	// /.well-known/c8s/routes (E4). Off, that path answers 404: the manifest
	// names hosts and backends a private deployment may not want public.
	PublishRoutes bool
	// Log is the Trust Authority the chain and its mesh CA evidence are
	// copied from; nil, or without PublishRoutes, those paths answer 404.
	Log LogSource
	// SessionTTL is the idle TTL: a session unused for this long is dropped.
	SessionTTL time.Duration
	// SessionMaxAge is the absolute session lifetime from establishment,
	// enforced regardless of activity. Defaults to defaultSessionMaxAge.
	SessionMaxAge time.Duration
	// EstablishRate and EstablishBurst meter attest-pq and attest-lb per
	// client. Default to defaultEstablishRate and defaultEstablishBurst.
	EstablishRate  rate.Limit
	EstablishBurst int
	// SessionRate and SessionBurst meter one session's authenticated tunnel
	// requests; they also size its replay window (replayWindowIDs). Default
	// to defaultSessionRate and defaultSessionBurst.
	SessionRate  rate.Limit
	SessionBurst int
	// ClientRate and ClientBurst meter a client's tunnel requests across its
	// sessions and the router key, and its route publication and chain reads;
	// they also size the key's replay window (keyReplayWindowIDs). Default to
	// defaultClientRate and defaultClientBurst.
	ClientRate  rate.Limit
	ClientBurst int
	// TunnelIOTimeout is how long reading a tunnel request body, or writing
	// its sealed response, may make no progress before the handler gives up.
	// It restarts after every read and every written chunk, so a slow client
	// is never cut off and a stalled one cannot hold tunnel budget. Defaults
	// to defaultTunnelIOTimeout.
	TunnelIOTimeout time.Duration
	// Relay passes a tunnel request for a session another replica issued to
	// that replica. nil refuses it as a session this replica does not hold.
	Relay *RelayConfig
	// Metrics registers the tunnel's metrics. nil registers none.
	Metrics prometheus.Registerer
}

// Server serves the c8s-verify endpoints.
type Server struct {
	cfg    Config
	log    *slog.Logger
	routes Router
	tag    replicaTag
	// random fills session IDs: crypto/rand outside tests.
	random    io.Reader
	routerKey *routerKey
	metrics   *tunnelMetrics
	// peers and relay find and reach the other replicas; nil without
	// Config.Relay.
	peers            *peerSet
	relay            *http.Client
	measuredPolicies *armtls.Journal
	// now is the service clock a tunnel request's timestamp may lead by
	// overenc.MaxClockAheadSeconds.
	now func() time.Time
	// establishLimiter meters attest-pq and attest-lb per client;
	// sessionLimiter meters one session's authenticated tunnel traffic; and
	// clientLimiter is the per-client aggregate over every session a client
	// holds, plus readiness.
	establishLimiter *issuer.IPRateLimiter
	sessionLimiter   *issuer.IPRateLimiter
	clientLimiter    *issuer.IPRateLimiter
	// maxReplayIDs bounds one session's replay window and minReplayShare is
	// the floor under a client's share of the replay pool (sessions.go).
	maxReplayIDs   int
	minReplayShare int

	mu         sync.Mutex
	sessions   map[string]*establishedSession // session id -> session
	sessionsBy *holders                       // client -> its session ids
	// replayIDs counts the request IDs every session's replay window
	// remembers, and replayIDsBy those of each client's sessions.
	replayIDs   int
	replayIDsBy map[string]int
	bindings    *Bindings
	// unboundOnce logs the first attest-lb handshake without a connection
	// identifier.
	unboundOnce  sync.Once
	servedLeaves servedLeaves

	sweepEvery time.Duration
	evictEvery time.Duration
	idleAfter  time.Duration

	// published is the copy of the Trust Authority's chain and mesh CA
	// evidence the router serves; nil without cfg.Log.
	published *publication

	readyzMu     sync.Mutex
	readyzAt     time.Time
	readyzCode   int
	readyzReason string
}

// NewServer constructs a Server.
func NewServer(cfg Config) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 5 * time.Minute
	}
	if cfg.SessionMaxAge <= 0 {
		cfg.SessionMaxAge = defaultSessionMaxAge
	}
	if cfg.TunnelIOTimeout <= 0 {
		cfg.TunnelIOTimeout = defaultTunnelIOTimeout
	}
	if cfg.EstablishRate <= 0 {
		cfg.EstablishRate = defaultEstablishRate
	}
	if cfg.EstablishBurst <= 0 {
		cfg.EstablishBurst = defaultEstablishBurst
	}
	if cfg.SessionRate <= 0 {
		cfg.SessionRate = defaultSessionRate
	}
	if cfg.SessionBurst <= 0 {
		cfg.SessionBurst = defaultSessionBurst
	}
	if cfg.ClientRate <= 0 {
		cfg.ClientRate = defaultClientRate
	}
	if cfg.ClientBurst <= 0 {
		cfg.ClientBurst = defaultClientBurst
	}
	windowIDs := replayWindowIDs(cfg.SessionRate, cfg.SessionBurst)
	if cfg.Relay != nil && cfg.Relay.Timeout <= 0 {
		relay := *cfg.Relay
		relay.Timeout = defaultRelayTimeout
		cfg.Relay = &relay
	}
	s := &Server{
		cfg:              cfg,
		log:              cfg.Logger,
		routes:           cfg.Routes,
		tag:              newReplicaTag(),
		random:           rand.Reader,
		measuredPolicies: armtls.NewJournal(cfg.MeasuredPoliciesFile),
		now:              time.Now,
		establishLimiter: newLimiter(cfg.EstablishRate, cfg.EstablishBurst, clientBuckets),
		sessionLimiter:   newLimiter(cfg.SessionRate, cfg.SessionBurst, sessionBuckets),
		clientLimiter:    newLimiter(cfg.ClientRate, cfg.ClientBurst, clientBuckets),
		maxReplayIDs:     windowIDs,
		minReplayShare:   max(maxReplayIDsTotal/maxSessions*minShare, windowIDs),
		sweepEvery:       sweepInterval,
		evictEvery:       limiterEvictInterval,
		idleAfter:        limiterIdleTimeout,
		sessions:         make(map[string]*establishedSession),
		sessionsBy:       newHolders(),
		replayIDsBy:      make(map[string]int),
		bindings:         cfg.Bindings,
		published:        newPublication(cfg.Log),
	}
	s.routerKey = newRouterKey(s.newSessionID(), keyReplayWindowIDs(cfg.ClientRate, cfg.ClientBurst))
	s.metrics = newTunnelMetrics(s)
	if cfg.Metrics != nil {
		cfg.Metrics.MustRegister(s.metrics)
	}
	if cfg.Relay != nil {
		s.relay = relayClient(cfg.Relay.Dial)
		s.peers = newPeerSet(cfg.Relay, s.tag, s.relay, s.log)
	}
	return s
}

func newLimiter(limit rate.Limit, burst, buckets int) *issuer.IPRateLimiter {
	limiter, err := issuer.NewIPRateLimiter(limit, burst, buckets)
	if err != nil {
		panic("taattest: " + err.Error())
	}
	return limiter
}

// Serve runs the sidecar until ctx is cancelled: the listener, its graceful
// shutdown, and the maintenance its stores need. It erases the router key
// when it returns.
func (s *Server) Serve(ctx context.Context, httpSrv *http.Server) error {
	defer s.routerKey.erase()
	go cmdsutil.ShutdownOnDone(ctx, httpSrv, shutdownGrace)
	go s.maintain(ctx)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// maintain evicts expired sessions, expired attest-lb bindings and quiet
// rate-limiter entries. It blocks until ctx is cancelled.
func (s *Server) maintain(ctx context.Context) {
	for _, limiter := range []*issuer.IPRateLimiter{s.establishLimiter, s.sessionLimiter, s.clientLimiter} {
		go limiter.EvictionLoop(ctx, s.evictEvery, s.idleAfter)
	}
	if s.peers != nil {
		go s.peers.run(ctx)
	}
	ticker := time.NewTicker(s.sweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sweep()
		}
	}
}

// Handler returns the chi router for the LB endpoints.
func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(server.RequestLogger)
	// Every request, matched or not, holds its connection's binding while it
	// runs, so the binding cannot lapse under a long request.
	r.Use(s.holdingBinding)

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	// Unmetered: the kubelet probes it through the same front door as the
	// public, so a per-client limit keyed on the address nginx records would
	// throttle the probe under externalTrafficPolicy: Cluster, which SNATs
	// every client onto the node. The cache below is what bounds a flood.
	r.Get("/readyz", s.handleReadyz)
	r.Method(http.MethodPost, wellKnownPrefix+"/attest-pq", s.establishing(http.HandlerFunc(s.handleAttestPQ)))
	// The pre-client-first shape. Kept registered so a stale client gets the
	// explicit 400 — never a 404 it might treat as transient, and never an
	// alias or downgrade.
	r.Get(wellKnownPrefix+"/attest-pq", func(w http.ResponseWriter, _ *http.Request) {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest,
			"attest-pq is client-first: POST a JSON body with nonce and xwing_ek")
	})
	r.Method(http.MethodGet, wellKnownPrefix+"/attest-lb", s.establishing(http.HandlerFunc(s.handleAttestLB)))
	// Over-encrypted application traffic: a single tunnel endpoint. The real
	// method/path/headers/body are sealed inside the request envelope, so nginx
	// only needs to route this one fixed path to the sidecar.
	r.Method(http.MethodPost, wellKnownPrefix+"/tunnel",
		s.limitTunnel(clientKey, s.frontDoorPathOf, s.handleTunnel))
	if s.cfg.PublishRoutes {
		r.Method(http.MethodGet, routes.PublicationPath, s.perClient(http.HandlerFunc(s.handleRoutePublication)))
		if s.cfg.Log != nil {
			r.Method(http.MethodGet, caEvidencePath, s.perClient(http.HandlerFunc(s.handleCAEvidence)))
			r.Method(http.MethodGet, logPath, s.perClient(http.HandlerFunc(s.handleLog)))
		}
	}
	return r
}

// holdingBinding holds the binding of the request's connection, if any, until
// the request ends.
func (s *Server) holdingBinding(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if held := s.bindings.Hold(r.Header.Get(routing.ConnectionHeader)); held != nil {
			defer held.Release()
		}
		next.ServeHTTP(w, r)
	})
}

// establishing rate-limits the session-establishment endpoints per client.
func (s *Server) establishing(next http.Handler) http.Handler {
	return issuer.RateLimitBy(s.establishLimiter, clientKey, next)
}

// perClient rate-limits on the client alone.
func (s *Server) perClient(next http.Handler) http.Handler {
	return issuer.RateLimitBy(s.clientLimiter, clientKey, next)
}

// limitTunnel is perClient for the tunnel, counting its refusals; key names
// the client as issuer.RateLimitBy's does. It runs before the session lookup,
// so a request the client aggregate refuses never reaches the store lock;
// pathOf labels its refusals.
func (s *Server) limitTunnel(key issuer.KeyFunc, pathOf func(id string) tunnelPath, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bucket := key(r)
		if bucket == "" {
			bucket = issuer.SourceAddrKey(r)
		}
		if !s.clientLimiter.Allow(bucket) {
			s.metrics.refuse(pathOf(r.Header.Get(sessionHeader)), refusedClientRate)
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	})
}

// clientKey charges a request to the address nginx recorded in X-Real-IP on
// the loopback hop. A request whose peer is not loopback did not come through
// the front door and is charged to its own address.
func clientKey(r *http.Request) string {
	client := frontDoorClient(r)
	if client == nil {
		return ""
	}
	return "client:" + issuer.ClientPrefix(client.String())
}

// frontDoorClient is the address nginx recorded in X-Real-IP, nil for a
// request that did not come through it.
func frontDoorClient(r *http.Request) net.IP {
	if peer := net.ParseIP(remoteHost(r)); peer == nil || !peer.IsLoopback() {
		return nil
	}
	return net.ParseIP(r.Header.Get("X-Real-IP"))
}

// clientAddress is the address clientBucket charges r to.
func clientAddress(r *http.Request) string {
	if client := frontDoorClient(r); client != nil {
		return client.String()
	}
	return remoteHost(r)
}

func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// clientBucket names the bucket a request's per-client state is counted in,
// falling back the same way the limiter does when there is no front door.
func clientBucket(r *http.Request) string {
	if key := clientKey(r); key != "" {
		return key
	}
	return issuer.SourceAddrKey(r)
}

// parseAttestPQRequest validates the attest-pq POST body and returns the
// decoded nonce and X-Wing encapsulation key, or writes the 400 and returns
// nil. There is no version, binding, or suite parameter: the endpoint serves
// exactly one construction, so there is nothing to negotiate.
func parseAttestPQRequest(w http.ResponseWriter, r *http.Request) (req types.AttestPQRequest, nonce, xwingEK []byte) {
	var body struct {
		types.AttestPQRequest
		// Raw, because a bool decodes null as false without an error.
		FollowDigests json.RawMessage `json:"follow_digests"`
		RouterKey     json.RawMessage `json:"router_key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, attestBodyLimit)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "invalid JSON")
		return types.AttestPQRequest{}, nil, nil
	}
	req = body.AttestPQRequest
	var ok bool
	if req.FollowDigests, ok = parseFlag(body.FollowDigests); !ok {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "follow_digests must be true or false")
		return types.AttestPQRequest{}, nil, nil
	}
	if req.RouterKey, ok = parseFlag(body.RouterKey); !ok {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "router_key must be true or false")
		return types.AttestPQRequest{}, nil, nil
	}
	nonce, err := base64.RawURLEncoding.DecodeString(req.Nonce)
	if err != nil {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "nonce must be base64url")
		return types.AttestPQRequest{}, nil, nil
	}
	// The transcript frames an exact 32-byte client nonce; refuse anything
	// else rather than truncate or pad the freshness binding.
	if len(nonce) != nonceBytes {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, fmt.Sprintf("nonce must be %d bytes, got %d", nonceBytes, len(nonce)))
		return types.AttestPQRequest{}, nil, nil
	}
	xwingEK, err = base64.RawURLEncoding.DecodeString(req.XWingEK)
	if err != nil {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "xwing_ek must be base64url")
		return types.AttestPQRequest{}, nil, nil
	}
	if len(xwingEK) != overenc.XWingEKBytes {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, fmt.Sprintf("xwing_ek must be %d bytes, got %d", overenc.XWingEKBytes, len(xwingEK)))
		return types.AttestPQRequest{}, nil, nil
	}
	return req, nonce, xwingEK
}

// parseFlag reads an optional JSON boolean member: absent is false, and any
// other type, null included, is not ok.
func parseFlag(raw json.RawMessage) (value, ok bool) {
	switch string(raw) {
	case "", "false":
		return false, true
	case "true":
		return true, true
	}
	return false, false
}

// attestNonce validates the attest-lb request shape and returns the decoded
// nonce, or writes the 400 and returns nil. The endpoint takes no binding or
// pq parameter: it serves exactly one binding, so there is nothing to
// negotiate, and a stale query-selecting client must get a loud 400, never
// something else than it expects.
func attestNonce(w http.ResponseWriter, r *http.Request) (nonceB64 string, nonce []byte) {
	q := r.URL.Query()
	// Presence, not value: `?pq=` is still a client that thinks it selects a
	// binding, and it must hear the 400 rather than be served silently.
	if q.Has("pq") {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "the pq query selector is gone: the endpoint path selects the binding")
		return "", nil
	}
	if q.Has("binding") {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "the attestation endpoints take no binding parameter")
		return "", nil
	}
	nonceB64 = q.Get("nonce")
	if nonceB64 == "" {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "missing nonce")
		return "", nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(nonceB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "nonce must be base64url")
		return "", nil
	}
	// Both transcripts frame an exact 32-byte client nonce; refuse anything
	// else rather than truncate or pad the freshness binding.
	if len(decoded) != nonceBytes {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, fmt.Sprintf("nonce must be %d bytes, got %d", nonceBytes, len(decoded)))
		return "", nil
	}
	return nonceB64, decoded
}

// handleAttestPQ serves the identity-bound over-encryption binding, client
// first: the client POSTs its nonce and X-Wing encapsulation key, the server
// encapsulates once, and report_data commits the front-door mode and the
// complete key exchange — the client's key, the server's ciphertext, the
// session id, and the nonce — plus the exact mesh leaf, issuing mesh CA and
// applied route digest to one domain-separated transcript, and the router key
// when the request asks for it. The leaf signs that transcript to prove
// possession of its private key, and the session is live when the response
// leaves; there is no second round trip.
func (s *Server) handleAttestPQ(w http.ResponseWriter, r *http.Request) {
	req, nonce, xwingEK := parseAttestPQRequest(w, r)
	if nonce == nil {
		return
	}
	applied, ok := s.routesAdmit(w)
	if !ok {
		return
	}
	digest := applied.Signed.Digest()
	// Ahead of the report this request would mint: a request the store will
	// not take costs no attestation.
	client := clientBucket(r)
	if err := s.sessionRoom(client); err != nil {
		s.refuseSession(w, err)
		return
	}
	if s.cfg.FrontDoorMode == "" {
		writeErr(w, http.StatusNotImplemented, types.ErrorCodeBindingUnavailable, "no front-door mode is configured on this LB")
		return
	}
	if s.cfg.MeshIdentityCertFile == "" || s.cfg.MeshIdentityKeyFile == "" || s.cfg.MeshIdentityCAFile == "" {
		writeErr(w, http.StatusNotImplemented, types.ErrorCodeBindingUnavailable, "identity-bound PQ is not configured on this LB")
		return
	}
	identity, err := s.meshIdentity()
	if err != nil {
		s.log.Error("mesh identity binding unavailable", "error", err)
		writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeBindingUnavailable, "identity-bound PQ credentials are temporarily unavailable")
		return
	}
	routerDigest, ok := s.routerDigest(w, identity)
	if !ok {
		return
	}

	xwingCT, sharedSecret, err := overenc.Encapsulate(xwingEK)
	if err != nil {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "invalid X-Wing encapsulation key")
		return
	}
	defer clear(sharedSecret)
	sessionID := s.newSessionID()

	var committedKey *overenc.RouterKey
	if req.RouterKey {
		committedKey = s.routerKey.key
	}
	reportData, proof, err := identity.bind(s.cfg.FrontDoorMode, xwingEK, xwingCT, sessionID, nonce, digest[:], committedKey)
	if err != nil {
		s.log.Error("bind mesh identity", "error", err)
		writeErr(w, http.StatusInternalServerError, types.ErrorCodeInternal, "mesh identity binding failed")
		return
	}

	evidence, platform, generation, err := s.cfg.Evidence.Evidence(r.Context(), reportData)
	if err != nil {
		s.log.Error("evidence provider failed", "error", err)
		writeErr(w, http.StatusBadGateway, types.ErrorCodeAttestationUnavailable, "could not obtain attestation evidence")
		return
	}

	var routerKey *types.RouterKey
	if req.RouterKey {
		if routerKey, err = s.routerKey.bundle(identity, reportData); err != nil {
			s.log.Error("sign router key", "error", err)
			writeErr(w, http.StatusInternalServerError, types.ErrorCodeInternal, "mesh identity binding failed")
			return
		}
	}

	newSession := overenc.NewServerSession
	if req.FollowDigests {
		newSession = overenc.NewFollowingServerSession
	}
	server, err := newSession(sharedSecret, reportData, sessionID)
	if err != nil {
		s.log.Error("derive session secrets", "error", err)
		writeErr(w, http.StatusInternalServerError, types.ErrorCodeInternal, "channel derivation failed")
		return
	}
	id := base64.RawURLEncoding.EncodeToString(sessionID)
	now := time.Now()
	bound := routing.Binding{RouteDigest: digest, RouterDigest: routerDigest}
	if err := s.addSession(client, id, establishedSession{server: server, bound: bound, createdAt: now, lastUsed: now}); err != nil {
		server.Erase()
		s.refuseSession(w, err)
		return
	}

	writeJSON(w, http.StatusOK, types.AttestationBundle{
		Version:          types.BindingAttestPQ,
		Platform:         platform,
		Generation:       generation,
		Nonce:            req.Nonce,
		Evidence:         evidence,
		TACertPEM:        string(identity.bundlePEM),
		FrontDoorMode:    s.cfg.FrontDoorMode,
		XWingEK:          req.XWingEK,
		XWingCT:          base64.RawURLEncoding.EncodeToString(xwingCT),
		SessionID:        id,
		IdentityProof:    proof,
		MeasuredPolicies: s.measuredPolicies.Policies(),
		RouteDigest:      hex.EncodeToString(digest[:]),
		SessionIdleTTL:   uint64(s.cfg.SessionTTL / time.Second),
		SessionMaxAge:    uint64(s.cfg.SessionMaxAge / time.Second),
		FollowDigests:    server.Following(),
		RouterKey:        routerKey,
	})
}

// handleAttestLB serves the ordinary-TLS binding: report_data commits the
// front-door mode, nonce, the exact serving leaf nginx presents, the exact
// mesh leaf, the issuing mesh CA and the applied route digest
// (overenc.LBTranscriptHash), and the mesh leaf signs that transcript. No
// over-encryption key exchange happens: the client recomputes the transcript
// from the leaf it observed on its own TLS connection and then rides that
// TLS. The handshake binds the public connection it arrived on to its route
// and router digests.
func (s *Server) handleAttestLB(w http.ResponseWriter, r *http.Request) {
	nonceB64, nonce := attestNonce(w, r)
	if nonce == nil {
		return
	}
	connection := r.Header.Get(routing.ConnectionHeader)
	if len(connection) > maxConnectionIDBytes {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "connection identifier too long")
		return
	}
	applied, ok := s.routesAdmit(w)
	if !ok {
		return
	}
	digest := applied.Signed.Digest()
	// The exact-DER binding detects leaf substitution, not key sharing: a
	// WebPKI Secret's serving key is host-visible, so the host could terminate
	// the client's TLS with the same leaf and proxy this request. Only a
	// TEE-held (ta or acme) serving key supports transport binding.
	if s.cfg.FrontDoorMode != types.FrontDoorModeTA && s.cfg.FrontDoorMode != types.FrontDoorModeACME {
		writeErr(w, http.StatusBadRequest, types.ErrorCodeExternalTLS,
			"attest-lb requires a TEE-held serving key (public_tls.mode=ta or acme); this front door is attest-pq-only")
		return
	}
	// Before the report, as for attest-pq.
	if err := s.connectionRoom(connection, clientKey(r)); err != nil {
		writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeSessionsBusy, err.Error())
		return
	}
	identity, err := s.meshIdentity()
	if err != nil {
		s.log.Error("mesh identity binding unavailable", "error", err)
		writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeBindingUnavailable, "mesh identity credentials are temporarily unavailable")
		return
	}
	servingLeafDER, ok := s.servingLeafOf(w, connection, identity)
	if !ok {
		return
	}
	routerDigest, ok := s.routerDigest(w, identity)
	if !ok {
		return
	}

	reportData, proof, err := identity.bindServingLeaf(s.cfg.FrontDoorMode, servingLeafDER, nonce, digest[:])
	if err != nil {
		s.log.Error("bind serving leaf", "error", err)
		writeErr(w, http.StatusInternalServerError, types.ErrorCodeInternal, "serving-leaf binding failed")
		return
	}

	evidence, platform, generation, err := s.cfg.Evidence.Evidence(r.Context(), reportData)
	if err != nil {
		s.log.Error("evidence provider failed", "error", err)
		writeErr(w, http.StatusBadGateway, types.ErrorCodeAttestationUnavailable, "could not obtain attestation evidence")
		return
	}

	servingLeafHash := sha256.Sum256(servingLeafDER)
	handshake := lbHandshake{
		bound:       routing.Binding{RouteDigest: digest, RouterDigest: routerDigest},
		servingLeaf: servingLeafHash,
	}
	if err := s.bindConnection(connection, clientKey(r), handshake); err != nil {
		writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeSessionsBusy, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, types.AttestationBundle{
		Version:           types.BindingAttestLB,
		Platform:          platform,
		Generation:        generation,
		Nonce:             nonceB64,
		Evidence:          evidence,
		TACertPEM:         string(identity.bundlePEM),
		FrontDoorMode:     s.cfg.FrontDoorMode,
		IdentityProof:     proof,
		ServingLeafSHA256: base64.RawURLEncoding.EncodeToString(servingLeafHash[:]),
		RouteDigest:       hex.EncodeToString(digest[:]),
		MeasuredPolicies:  s.measuredPolicies.Policies(),
	})
}

// routesAdmit refuses an attested handshake while no route manifest is applied
// (A2) or the applied one is stale (F2), each with its own code so a client
// can tell an unconfigured router from one cut off from the Trust Authority. It returns
// the manifest it loaded, whose digest the handshake's evidence binds (E1);
// the handshake loads no other (E2). Later requests in the session route only
// while that manifest is still the applied one.
func (s *Server) routesAdmit(w http.ResponseWriter) (*routing.Applied, bool) {
	return s.admitRoutes(w, writeErr)
}

// admitRoutes is routesAdmit answering a refusal through refuse.
func (s *Server) admitRoutes(w http.ResponseWriter, refuse func(w http.ResponseWriter, status int, code, msg string)) (*routing.Applied, bool) {
	applied, err := s.routes.Session()
	switch {
	case errors.Is(err, routing.ErrStale):
		refuse(w, http.StatusServiceUnavailable, types.ErrorCodeRoutesStale, "the applied route manifest is stale")
		return nil, false
	case err != nil || applied == nil:
		refuse(w, http.StatusServiceUnavailable, types.ErrorCodeRoutesUnavailable, "no route manifest is applied yet")
		return nil, false
	}
	return applied, true
}

// connectionRoom reports whether bindConnection would admit connection for
// client. A handshake without a connection identifier binds nothing.
func (s *Server) connectionRoom(connection, client string) error {
	if connection == "" {
		return nil
	}
	return s.bindings.room(connection, client)
}

// bindConnection binds connection to handshake. A handshake that did not come
// through nginx has no connection identifier and binds nothing.
func (s *Server) bindConnection(connection, client string, handshake lbHandshake) error {
	if connection == "" {
		s.unboundOnce.Do(func() {
			s.log.Warn("attest-lb handshake without " + routing.ConnectionHeader + ": its connection is not bound; binding needs the nginx relay to set the header")
		})
		return nil
	}
	return s.bindings.bind(connection, client, handshake)
}

// checkExpectedWorkload inspects leaf's matched-workload stamp. When
// ExpectedWorkload is set, an absent, malformed or mismatched stamp returns a
// public-safe refusal reason (never naming either workload) and structured log
// fields with the specifics.
func (s *Server) checkExpectedWorkload(leaf *x509.Certificate) (stamp *armtls.MatchedWorkload, reason string, detail []any) {
	stamp, err := armtls.MatchedWorkloadFromCert(leaf)
	if s.cfg.ExpectedWorkload == "" {
		if err != nil {
			return nil, "", nil
		}
		return stamp, "", nil
	}
	switch {
	case err != nil:
		return nil, "matched-workload stamp malformed", []any{"error", err}
	case stamp == nil:
		return nil, "mesh identity leaf carries no matched-workload stamp", nil
	case stamp.Name != s.cfg.ExpectedWorkload:
		// Both names are this front door's configuration and this body is
		// reachable from the public internet; name them only in the log.
		return nil, "mesh identity leaf is stamped for a different workload",
			[]any{"stamped", stamp.Name, "expected", s.cfg.ExpectedWorkload}
	}
	return stamp, "", nil
}

// routerDigest returns the router digest of identity's leaf, syncing the
// router to it first. When ExpectedWorkload is set, an absent, malformed or
// mismatched stamp refuses the handshake with binding_unavailable. While the
// router's tracked digest differs from the leaf's, it also refuses.
func (s *Server) routerDigest(w http.ResponseWriter, identity *meshIdentity) (string, bool) {
	stamp, reason, detail := s.checkExpectedWorkload(identity.leaf)
	if reason != "" {
		s.log.Warn("mesh identity stamp check refused handshake", append([]any{"reason", reason}, detail...)...)
		writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeBindingUnavailable, reason)
		return "", false
	}
	var leaf string
	if stamp != nil {
		leaf = string(stamp.AllowlistDigest)
	}
	current, err := s.routes.SyncRouterDigest(leaf)
	switch {
	case err != nil:
		s.log.Warn("router credential unreadable; refusing the handshake", "error", err)
	case current != leaf:
		// Clients retry through a renewal; one line each would flood.
		s.log.Debug("router digest differs from the attested mesh leaf's; refusing the handshake")
	default:
		return leaf, true
	}
	writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeBindingUnavailable, "the router's mesh identity is renewing; retry shortly")
	return "", false
}

// meshIdentity loads the mesh credential set from the three files.
func (s *Server) meshIdentity() (*meshIdentity, error) {
	return loadMeshIdentity(s.cfg.MeshIdentityCertFile, s.cfg.MeshIdentityKeyFile, s.cfg.MeshIdentityCAFile)
}

// servingLeafOf returns the serving leaf connection presents, or writes the
// refusal. nginx reads its certificate per TLS handshake, so a connection
// keeps the leaf it opened with across renewals: for a bound connection that
// is the leaf its binding attested, while kept and unexpired; otherwise the
// leaf nginx serves new connections now. A ta front door serves the mesh
// identity leaf, taken from identity so it cannot race a rotation; an acme
// one serves --serving-cert-file, admitted inside its and its chain's
// validity windows.
func (s *Server) servingLeafOf(w http.ResponseWriter, connection string, identity *meshIdentity) ([]byte, bool) {
	if hash, bound := s.bindings.servingLeaf(connection); bound {
		if der, kept := s.servedLeaves.find(hash, time.Now()); kept {
			return der, true
		}
	}
	// Warn, not Error, on every refusal below: they repeat on every request
	// until renewal recovers, and renewal monitoring alerts on them.
	leaf := servedLeaf{der: identity.leaf.Raw, expires: identity.servedUntil}
	if s.cfg.FrontDoorMode != types.FrontDoorModeACME {
		// nginx refuses to load a tls.crt with a block it cannot parse and
		// keeps serving its previous one, so this leaf cannot be bound.
		if identity.chainErr != nil {
			s.log.Warn("attest-lb binding unavailable", "error", identity.chainErr)
			writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeBindingUnavailable,
				"the serving certificate is unavailable; attest-lb cannot bind this connection")
			return nil, false
		}
		if time.Now().After(leaf.expires) {
			s.log.Warn("attest-lb serving leaf rejected", "error", "mesh identity served with an expired chain", "chain_expires", leaf.expires)
			writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeServingLeafRejected,
				"the served certificate chain has expired; attest-lb cannot bind this connection")
			return nil, false
		}
	} else {
		// A missing cert.pem is normal before the first ACME order completes.
		cert, served, err := s.servingLeaf()
		if err != nil {
			s.log.Warn("attest-lb binding unavailable", "error", err)
			writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeBindingUnavailable,
				"the serving certificate is unavailable; attest-lb cannot bind this connection")
			return nil, false
		}
		if err := checkACMEServingLeaf(cert, served.expires); err != nil {
			s.log.Warn("attest-lb serving leaf rejected", "error", err, "not_before", cert.NotBefore, "not_after", cert.NotAfter, "chain_expires", served.expires)
			writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeServingLeafRejected,
				"the serving certificate or its chain is outside its validity window; attest-lb cannot bind this connection")
			return nil, false
		}
		leaf = served
	}
	s.servedLeaves.remember(leaf)
	return leaf.der, true
}

// servedLeaf is a serving leaf and when the chain it was served with
// expires: the first NotAfter in it, as get-cert expires a generation.
type servedLeaf struct {
	der     []byte
	expires time.Time
}

// servedLeaves holds the last maxServedLeaves serving leaves attest-lb
// attested, oldest first. Its zero value is empty and ready.
type servedLeaves struct {
	mu     sync.Mutex
	leaves []servedLeaf
}

func (l *servedLeaves) remember(leaf servedLeaf) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, kept := l.findLocked(sha256.Sum256(leaf.der)); kept {
		return
	}
	l.leaves = append(l.leaves, leaf)
	if len(l.leaves) > maxServedLeaves {
		l.leaves = l.leaves[1:]
	}
}

// find returns the DER of the kept leaf whose SHA-256 is hash, unless its
// chain has expired by now.
func (l *servedLeaves) find(hash [sha256.Size]byte, now time.Time) ([]byte, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	leaf, kept := l.findLocked(hash)
	if !kept || now.After(leaf.expires) {
		return nil, false
	}
	return leaf.der, true
}

func (l *servedLeaves) findLocked(hash [sha256.Size]byte) (servedLeaf, bool) {
	for _, leaf := range l.leaves {
		if sha256.Sum256(leaf.der) == hash {
			return leaf, true
		}
	}
	return servedLeaf{}, false
}

// servingLeaf reads the acme serving-leaf PEM nginx serves new connections:
// the first CERTIFICATE block, then the rest of its chain, as
// ssl_certificate reads the same file. It is read per request so a renewal is
// picked up without restarting the sidecar. Exactly one leaf is committed;
// per-SNI or multi-certificate serving is unsupported and fails the client's
// exact-DER comparison closed.
func (s *Server) servingLeaf() (*x509.Certificate, servedLeaf, error) {
	if s.cfg.ServingCertFile == "" {
		return nil, servedLeaf{}, fmt.Errorf("no --serving-cert-file configured")
	}
	pemBytes, err := os.ReadFile(s.cfg.ServingCertFile)
	if err != nil {
		return nil, servedLeaf{}, fmt.Errorf("read serving cert: %w", err)
	}
	certs, err := certutil.ParsePEMCertificates(pemBytes)
	if err != nil {
		return nil, servedLeaf{}, fmt.Errorf("serving cert %q: %w", s.cfg.ServingCertFile, err)
	}
	leaf, chain := certs[0], certs[1:]
	return leaf, servedLeaf{der: leaf.Raw, expires: chainExpiry(leaf, chain...)}, nil
}

// handleReadyz gates readiness on the committed mesh identity, not the outer
// serving leaf: with --expected-workload set, ready means the whole credential
// the attestation endpoints would serve loads — leaf matching its private key,
// leaf and issuing CA both inside their validity windows, chain to a configured
// mesh CA — *and* that leaf carries a valid matched-workload stamp naming that
// workload. So ingress never routes external traffic to a front door whose
// committed identity is unusable or unnamed (initial deploy, or a post-foreign
// renewal). Absent, malformed, or duplicate stamps fail closed. Without the
// flag, today's always-ready behavior is kept.
//
// nginx proxies this endpoint from the public front door (location = /readyz),
// so the 503 body carries a reason that is not configuration and the specifics
// go to the log.
func (s *Server) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	code, reason := s.readiness()
	w.WriteHeader(code)
	if reason != "" {
		fmt.Fprintln(w, reason)
	}
}

// readiness answers from a result no older than readyzCacheTTL. Concurrent
// probes collapse onto one computation of it, so the cost of a flood is the
// cost of one check per TTL.
func (s *Server) readiness() (int, string) {
	s.readyzMu.Lock()
	defer s.readyzMu.Unlock()
	if !s.readyzAt.IsZero() && time.Since(s.readyzAt) < readyzCacheTTL {
		return s.readyzCode, s.readyzReason
	}
	s.readyzCode, s.readyzReason = s.computeReadiness()
	s.readyzAt = time.Now()
	return s.readyzCode, s.readyzReason
}

func (s *Server) computeReadiness() (int, string) {
	if s.cfg.ExpectedWorkload == "" {
		return http.StatusOK, ""
	}
	notReady := func(reason string, detail ...any) (int, string) {
		s.log.Warn("readiness gate withholding traffic", append([]any{"reason", reason}, detail...)...)
		return http.StatusServiceUnavailable, reason
	}
	// Exactly the load attest-pq/attest-lb do: reading and parsing the leaf
	// alone would report ready on a credential those endpoints refuse — an
	// expired leaf above all, which is what this gate exists to catch, since
	// stamped leaves carry a short TTL (issuer.MaxNamedLeafTTL).
	identity, err := s.meshIdentity()
	if err != nil {
		return notReady("mesh identity credentials unusable", "error", err)
	}
	if _, reason, detail := s.checkExpectedWorkload(identity.leaf); reason != "" {
		return notReady(reason, detail...)
	}
	return http.StatusOK, ""
}

// refuseSession maps a refused session onto the wire. A colliding id is a
// 128-bit random collision, so it is this server's fault, not the caller's.
func (s *Server) refuseSession(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errSessionInUse):
		s.log.Error("session id collision", "error", err)
		writeErr(w, http.StatusInternalServerError, types.ErrorCodeInternal, "session id generation failed")
	case errors.Is(err, errStoreFull):
		writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeAttestationUnavailable, err.Error())
	default:
		writeErr(w, http.StatusTooManyRequests, types.ErrorCodeTooManyRequests, err.Error())
	}
}

// handleTunnel terminates the over-encryption: it opens the sealed request,
// accepts it into its session's replay window, forwards it by the applied
// route manifest, and streams the sealed response back as the backend sends
// it. Failures before the request authenticates are unsealed JSON errors;
// after it, refusals are sealed. A request for a session or key another
// replica issued is relayed to it; one for this replica's key is a key
// request.
func (s *Server) handleTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get(sessionHeader)
	session, ok := s.lookupSession(id)
	if !ok {
		if s.routerKey.names(id) {
			s.serveKeyTunnel(w, r, clientBucket(r))
			return
		}
		if tag, relayed := s.ownerTag(id); relayed {
			s.relayTunnel(w, r, tag)
			return
		}
		s.metrics.refuse(pathSession, refusedUnknownSession)
		refuseUnread(w, http.StatusUnauthorized, types.ErrorCodeChannelError, "no over-encryption session")
		return
	}
	defer s.releaseSession(session)
	s.serveTunnel(w, r, id, session, clientBucket(r))
}

// serveTunnel serves a tunnel request on a session this replica holds,
// charging its in-flight budget to client.
func (s *Server) serveTunnel(w http.ResponseWriter, r *http.Request, id string, session *establishedSession, client string) {
	defer s.metrics.serving(pathSession)()
	rc, release, ok := s.admitTunnel(w, r, client, pathSession)
	if !ok {
		return
	}
	defer release()
	// Runs before release: the budget stays held until the response is on
	// the wire.
	defer s.endTunnelResponse(rc)

	opened, ok := s.openTunnelRequest(w, r, rc, session.server)
	if !ok {
		return
	}
	// Charged only once the request authenticates, so a caller that knows a
	// session id but not its keys cannot spend the session's budget. Every
	// request the replay window accepts is charged first, which is what
	// bounds the window (replayWindowIDs).
	if !s.sessionLimiter.Allow("session:" + id) {
		s.metrics.refuse(pathSession, refusedSessionRate)
		writeErr(w, http.StatusTooManyRequests, types.ErrorCodeTooManyRequests, "the session's request rate is exceeded")
		return
	}
	frames, err := session.server.NewResponseWriter(frameWriter{w: w, rc: rc, deadline: s.tunnelIODeadline}, opened)
	if err != nil {
		// Unsealed because there is nothing to seal with. Nothing is
		// recorded yet, so the holder's "outcome unknown" is true.
		s.metrics.refuse(pathSession, refusedInternal)
		s.log.Error("start tunnel response", "status", http.StatusInternalServerError, "code", types.ErrorCodeInternal, "stage", "response_seal", "error_class", routing.ErrorClass(err))
		writeErr(w, http.StatusInternalServerError, types.ErrorCodeInternal, "response sealing failed")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	resp, refusal := s.routeTunnelRequest(r, id, session, opened)
	if refusal != nil {
		s.metrics.refuse(pathSession, sealedRefusal(*refusal))
		s.log.Info("tunnel request refused", "status", refusal.Status, "code", refusal.Code)
		if err := frames.WriteRefusal(*refusal); err != nil {
			s.log.Warn("tunnel refusal not sent", "status", refusal.Status, "code", refusal.Code, "stage", "refusal_write", "error_class", routing.ErrorClass(err))
		}
		return
	}
	defer resp.Body.Close()
	s.streamTunnelResponse(frames, resp)
}

// routeTunnelRequest accepts opened and forwards it, or returns the refusal to
// seal.
func (s *Server) routeTunnelRequest(r *http.Request, id string, session *establishedSession, opened overenc.OpenedRequest) (routing.TunnelResponse, *types.TunnelRefusal) {
	env, refusal := s.acceptTunnelRequest(id, session, opened)
	if refusal != nil {
		return routing.TunnelResponse{}, refusal
	}
	resp, refusal := s.forwardTunnelRequest(r, env, session.bound)
	if refusal != nil && !session.server.Following() {
		// Ended before the refusal is written, so no request after it is
		// routed; the refusal's response key is already derived.
		s.endSession(id)
	}
	return resp, refusal
}

func (s *Server) tunnelIODeadline() time.Time {
	return time.Now().Add(s.cfg.TunnelIOTimeout)
}

// admitTunnel checks r's declared size, reserves its tunnel budget for client
// and sets its I/O deadlines, counting a refusal under path. It returns the
// budget's release, non-nil whenever it admits.
func (s *Server) admitTunnel(w http.ResponseWriter, r *http.Request, client string, path tunnelPath) (*http.ResponseController, func(), bool) {
	if r.ContentLength > tunnelBodyLimit {
		s.metrics.refuse(path, refusedRecordTooLarge)
		refuseUnread(w, http.StatusRequestEntityTooLarge, types.ErrorCodeChannelError, "tunnel record exceeds 8 MiB; send a smaller request")
		return nil, nil, false
	}
	// Anyone can open a session, so the per-client share is what bounds a
	// single client.
	recordBytes := r.ContentLength
	if recordBytes < 0 {
		recordBytes = tunnelBodyLimit
	}
	release, ok := s.routes.Acquire(client, recordBytes)
	if !ok {
		s.metrics.refuse(path, refusedBudget)
		refuseUnread(w, http.StatusServiceUnavailable, types.ErrorCodeTunnelBusy, "too many tunnelled requests in flight")
		return nil, nil, false
	}
	rc := http.NewResponseController(w)
	if err := errors.Join(rc.SetReadDeadline(s.tunnelIODeadline()), rc.SetWriteDeadline(s.tunnelIODeadline())); err != nil {
		release()
		s.metrics.refuse(path, refusedInternal)
		s.log.Error("tunnel deadlines unsupported", "error", err)
		writeErr(w, http.StatusInternalServerError, types.ErrorCodeInternal, "tunnel deadlines unsupported")
		return nil, nil, false
	}
	return rc, release, true
}

// refuseUnread answers before the request body is read and closes the
// connection, so net/http does not wait on the unread body.
func refuseUnread(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Connection", "close")
	writeErr(w, status, code, msg)
}

// openTunnelRequest authenticates the sealed request. Nothing is recorded:
// acceptTunnelRequest decides on replay.
func (s *Server) openTunnelRequest(w http.ResponseWriter, r *http.Request, rc *http.ResponseController, server *overenc.ServerSession) (overenc.OpenedRequest, bool) {
	sealed, ok := s.readTunnelRecord(w, r, rc, pathSession)
	if !ok {
		return overenc.OpenedRequest{}, false
	}
	opened, err := server.OpenRequest(sealed)
	if err != nil {
		s.metrics.refuse(pathSession, refusedDecrypt)
		writeErr(w, http.StatusBadRequest, types.ErrorCodeChannelError, "decrypt failed")
		return overenc.OpenedRequest{}, false
	}
	return opened, true
}

// readTunnelRecord reads r's whole sealed record, or answers why it cannot,
// counting the refusal under path.
func (s *Server) readTunnelRecord(w http.ResponseWriter, r *http.Request, rc *http.ResponseController, path tunnelPath) ([]byte, bool) {
	// MaxBytesReader, unlike a LimitReader, fails an oversized body and makes
	// net/http close the connection rather than drain the rest with no
	// deadline while the budget is held.
	body := deadlineReader{
		ReadCloser: r.Body,
		extend: func() error {
			return rc.SetReadDeadline(s.tunnelIODeadline())
		},
	}
	sealed, err := io.ReadAll(http.MaxBytesReader(w, body, tunnelBodyLimit))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		s.metrics.refuse(path, refusedRecordTooLarge)
		writeErr(w, http.StatusRequestEntityTooLarge, types.ErrorCodeChannelError, "tunnel record exceeds 8 MiB; send a smaller request")
		return nil, false
	case err != nil:
		s.metrics.refuse(path, refusedRecordUnread)
		writeErr(w, http.StatusBadRequest, types.ErrorCodeChannelError, "read record")
		return nil, false
	}
	return sealed, true
}

// acceptTunnelRequest decodes the opened request and records it as accepted,
// or returns the refusal to seal. The decoded request carries the session's
// exporter. A strict session's request that names digests is refused, not
// routed with them dropped: a named digest restricts where the request may go.
func (s *Server) acceptTunnelRequest(id string, session *establishedSession, opened overenc.OpenedRequest) (types.TunnelRequest, *types.TunnelRefusal) {
	env, err := overenc.DecodeRequest(opened.Plaintext)
	if err != nil {
		return types.TunnelRequest{}, &types.TunnelRefusal{Status: http.StatusBadRequest, Code: types.ErrorCodeChannelError}
	}
	if !session.server.Following() && (len(env.ExpectRoute) > 0 || len(env.ExpectRouter) > 0) {
		return types.TunnelRequest{}, &types.TunnelRefusal{Status: http.StatusBadRequest, Code: types.ErrorCodeChannelError}
	}
	clock := uint64(max(s.now().Unix(), 0))
	if refusal := acceptRefusal(s.acceptRequest(id, session, opened, clock), clock); refusal != nil {
		return types.TunnelRequest{}, refusal
	}
	// The backend trusts this header to name the channel the request arrived
	// on, so a client-supplied value is dropped, never forwarded.
	env.Headers = setHeaderField(env.Headers, routing.ExporterHeader,
		base64.RawURLEncoding.EncodeToString(session.server.Exporter()))
	return env, nil
}

// acceptRefusal is the refusal acceptRequest's err becomes, nil for none.
// clock is the service clock the request was checked against.
func acceptRefusal(err error, clock uint64) *types.TunnelRefusal {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errSessionGone):
		return &types.TunnelRefusal{Status: http.StatusUnauthorized, Code: types.ErrorCodeChannelError}
	case errors.Is(err, overenc.ErrRequestReplayed):
		return &types.TunnelRefusal{Status: http.StatusBadRequest, Code: types.ErrorCodeRequestReplayed}
	case errors.Is(err, overenc.ErrRequestExpired):
		return &types.TunnelRefusal{Status: http.StatusBadRequest, Code: types.ErrorCodeRequestExpired}
	case errors.Is(err, overenc.ErrClockSkew):
		return &types.TunnelRefusal{Status: http.StatusBadRequest, Code: types.ErrorCodeClockSkew, Time: clock}
	default: // overenc.ErrReplayWindowFull
		return &types.TunnelRefusal{Status: http.StatusServiceUnavailable, Code: types.ErrorCodeTunnelBusy}
	}
}

// forwardTunnelRequest returns the response to seal: the backend's, or the 502
// a forwarding failure becomes; or the refusal of a request a digest it holds
// to no longer admits.
func (s *Server) forwardTunnelRequest(r *http.Request, env types.TunnelRequest, bound routing.Binding) (routing.TunnelResponse, *types.TunnelRefusal) {
	resp, err := s.routes.Forward(r, env, bound)
	var changed *routing.BindingChangedError
	if errors.As(err, &changed) {
		return routing.TunnelResponse{}, &types.TunnelRefusal{
			Status:      http.StatusServiceUnavailable,
			Code:        changed.Code,
			RouteDigest: changed.RouteDigest,
			TACertPEM:   changed.TACertPEM,
		}
	}
	if err != nil {
		var be *routing.BackendError
		if errors.As(err, &be) {
			s.log.Warn("backend forward failed", "status", http.StatusBadGateway, "backend", be.Backend, "stage", be.Stage, "error_class", routing.ErrorClass(be.Err), "method", server.SafeMethod(env.Method))
		} else {
			s.log.Warn("backend forward failed", "status", http.StatusBadGateway, "stage", "forward", "error_class", routing.ErrorClass(err), "method", server.SafeMethod(env.Method))
		}
		return backendError(), nil
	}
	return resp, nil
}

func backendError() routing.TunnelResponse {
	return routing.TunnelResponse{
		Head: types.TunnelResponseHead{Status: http.StatusBadGateway},
		Body: io.NopCloser(strings.NewReader("backend error")),
	}
}

// streamTunnelResponse seals resp into frames as the backend body arrives. A
// head the holder would refuse is sealed as a 502. A body that fails after the
// head ends the response without its final frame, which the holder reports as
// truncation.
func (s *Server) streamTunnelResponse(frames *overenc.ResponseWriter, resp routing.TunnelResponse) {
	err := writeTunnelHead(frames, resp)
	if isUnsealableHead(err) {
		s.log.Warn("backend response head cannot be sealed", "status", http.StatusBadGateway, "backend_status", resp.Head.Status, "headers", len(resp.Head.Headers), "stage", "response_head", "error_class", routing.ErrorClass(err))
		resp = backendError()
		err = writeTunnelHead(frames, resp)
	} else if resp.Head.Status >= http.StatusBadRequest {
		s.log.Info("tunnel response error", "status", resp.Head.Status)
	}
	if err != nil || resp.Body == http.NoBody {
		return
	}
	buf := make([]byte, tunnelReadBytes)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, err := frames.Write(buf[:n]); err != nil {
				return
			}
		}
		if errors.Is(err, io.EOF) {
			_ = frames.Finish()
			return
		}
		if err != nil {
			s.log.Warn("backend response body failed", "status", resp.Head.Status, "stage", "response_body", "error_class", routing.ErrorClass(err))
			return
		}
	}
}

// isUnsealableHead reports whether err refused a backend head before writing
// it: too large for one frame, or one the holder would not open.
func isUnsealableHead(err error) bool {
	return errors.Is(err, overenc.ErrHeadTooLarge) || errors.Is(err, overenc.ErrMalformedEnvelope)
}

// writeTunnelHead seals resp's head as frame 0, the final frame when the body
// is known to be empty.
func writeTunnelHead(frames *overenc.ResponseWriter, resp routing.TunnelResponse) error {
	if resp.Body == http.NoBody {
		return frames.WriteHeadOnly(resp.Head)
	}
	return frames.WriteHead(resp.Head)
}

// frameWriter writes each sealed frame in tunnelWriteChunk pieces, each
// flushed under a fresh write deadline, so a frame reaches the client once it
// is sealed and a client that keeps reading is never cut off.
type frameWriter struct {
	w        http.ResponseWriter
	rc       *http.ResponseController
	deadline func() time.Time
}

func (f frameWriter) Write(frame []byte) (int, error) {
	written := 0
	for written < len(frame) {
		// handleTunnel checked that the connection takes deadlines.
		_ = f.rc.SetWriteDeadline(f.deadline())
		n, err := f.w.Write(frame[written:min(len(frame), written+tunnelWriteChunk)])
		written += n
		if err != nil {
			return written, err
		}
		if err := f.rc.Flush(); err != nil {
			return written, err
		}
	}
	return written, nil
}

// deadlineReader calls extend before every Read, so a read deadline it pushes
// forward expires only when no data arrives for its whole window.
type deadlineReader struct {
	io.ReadCloser
	extend func() error
}

func (d deadlineReader) Read(p []byte) (int, error) {
	if err := d.extend(); err != nil {
		return 0, err
	}
	return d.ReadCloser.Read(p)
}

// setHeaderField replaces every field named name (case-insensitively) with one
// field carrying value.
func setHeaderField(fields []types.HeaderField, name, value string) []types.HeaderField {
	kept := fields[:0]
	for _, f := range fields {
		if !strings.EqualFold(f.Name, name) {
			kept = append(kept, f)
		}
	}
	return append(kept, types.HeaderField{Name: name, Value: value})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, types.ErrorResponse{Error: code, Message: msg})
}
