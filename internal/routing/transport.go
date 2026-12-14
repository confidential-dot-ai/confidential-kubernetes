package routing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

const (
	dialTimeout      = 5 * time.Second
	handshakeTimeout = 10 * time.Second
	// INVARIANT: shorter than any backend's keep-alive timeout (gunicorn's is 2 s).
	idleConnTimeout = time.Second
)

// TransportConfig configures Transports.
type TransportConfig struct {
	// MeshIdentity is the router's mesh leaf, presented to every backend, and
	// the CAs anchoring workload backends. A mesh dial takes both from one
	// resolution; an address backend resolves them separately.
	MeshIdentity CredentialSource
	// Allowlist, when set, lets a workload backend stamped under another
	// allowlist than the router's pass when the entry its stamp names is the
	// same in both documents (B8). nil requires equal digests.
	Allowlist AllowlistHistory
	// Logger reports a router leaf whose stamp does not parse, once per leaf.
	// nil uses slog.Default.
	Logger *slog.Logger
	// Agents is where Retain checks that an agent backend's pool still
	// reaches the address discovery reports for it. nil keeps none.
	Agents *AgentIndex
}

// routerLeaf hands one generation's leaf to a mesh handshake. Renewal is
// get-cert's: a configuration built from this carries one connection.
type routerLeaf struct {
	cert *tls.Certificate
}

func (l routerLeaf) Provision(context.Context) (*tls.Certificate, time.Duration, error) {
	return l.cert, 0, nil
}

// Transports caches separate pinned and unpinned workload transports and one
// transport per address backend. Connections stay within their backend and pin.
// It is safe for concurrent use.
type Transports struct {
	cfg TransportConfig

	// gen holds the active credential generation for lock-free pool lookups;
	// writers hold mu to populate misses, retire generations, or update expiry.
	gen atomic.Pointer[transportGen]
	mu  sync.Mutex

	stamp stampCache
	// entries compares a backend's entry with the router's; nil without
	// TransportConfig.Allowlist.
	entries *entryDocs
}

// transportGen holds one credential generation's pools and metadata for
// lock-free reads. caDigest, routerDigest, and routerDigestKnown are immutable
// after publication; writers hold Transports.mu.
type transportGen struct {
	// caDigest identifies the mesh CA bundle last seen by dropMeshPools.
	caDigest [sha256.Size]byte
	// routerDigest is the router stamp's allowlist digest last read, empty
	// for an unstamped leaf; routerDigestKnown is false until the first read.
	routerDigest      string
	routerDigestKnown bool
	// leafExpiry is the earliest expiry of the router leaves handed to
	// handshakes since the pools were last retired, nil for none.
	leafExpiry atomic.Pointer[time.Time]
	pools      sync.Map // poolKey -> pooled
}

func (g *transportGen) expired() bool {
	exp := g.leafExpiry.Load()
	return exp != nil && !time.Now().Before(*exp)
}

// setLeafExpiryLocked lowers leafExpiry to expiry. Caller holds Transports.mu.
func (g *transportGen) setLeafExpiryLocked(expiry time.Time) {
	if cur := g.leafExpiry.Load(); cur != nil && !expiry.Before(*cur) {
		return
	}
	g.leafExpiry.Store(&expiry)
}

// pooled is a cached transport, whether it reaches a workload backend, and
// the router digest it was built under.
type pooled struct {
	*http.Transport
	backend      routes.Backend
	workload     bool
	routerDigest string
}

type poolKey struct {
	backend string
	pinned  bool
}

// errBackendDigestMismatch fails a workload backend whose entry differs
// between the allowlist its leaf was stamped under and the router's (B8).
var errBackendDigestMismatch = errors.New("routing: backend allowlist entry differs from the router's")

// damagedRouterStamp is the tracked digest of a leaf whose stamp fails to
// parse: shorter than any real digest and never empty.
const damagedRouterStamp = "damaged"

// errRouterStampDamaged fails every workload dial while the router's own leaf
// carries a stamp that does not parse. The fault is the router's, not the
// backend's.
var errRouterStampDamaged = errors.New("routing: router stamp damaged")

// errRouterCredential, errBackendDial and errBackendHandshake mark where a
// workload dial failed, for the stage that backendFailure logs: before any
// connection, on the connection attempt, and in the handshake. An address
// backend's dial marks the last two the same way.
var (
	errRouterCredential = errors.New("routing: router credential unavailable for the dial")
	errBackendDial      = errors.New("routing: backend dial failed")
	errBackendHandshake = errors.New("routing: backend handshake failed")
)

// errRouterRenewed refuses a pinned workload dial whose router leaf carries
// another digest than its pool's tag.
var errRouterRenewed = errors.New("routing: router leaf renewed under another allowlist digest")

// stampCache holds the router stamp of the last leaf it parsed, so an
// unchanged leaf is parsed once.
type stampCache struct {
	log   *slog.Logger
	mu    sync.Mutex
	raw   []byte
	stamp *armtls.MatchedWorkload
	err   error
}

// of returns the matched-workload stamp on cert's leaf, nil when it carries
// none.
func (c *stampCache) of(cert *tls.Certificate) (*armtls.MatchedWorkload, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, errors.New("routing: no router leaf")
	}
	raw := cert.Certificate[0]
	c.mu.Lock()
	if c.raw != nil && bytes.Equal(c.raw, raw) {
		stamp, err := c.stamp, c.err
		c.mu.Unlock()
		return stamp, err
	}
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(raw); err != nil {
			c.mu.Unlock()
			return nil, fmt.Errorf("routing: parse router leaf: %w", err)
		}
	}
	c.raw = raw
	c.stamp, c.err = armtls.MatchedWorkloadFromCert(leaf)
	stamp, err := c.stamp, c.err
	c.mu.Unlock()
	if err != nil {
		// Once per leaf, outside the lock so a slow handler never stalls
		// dials: the per-request refusals log at Debug.
		c.log.Error("router stamp damaged", "error", err)
	}
	return stamp, err
}

// routerDigestOf is the allowlist digest of the router stamp on cred's leaf,
// nil for an unstamped leaf: that router has no policy digest to bind and
// checks backends by name alone (B9). A damaged stamp is an error, never
// absence.
func (t *Transports) routerDigestOf(cred MeshCredential) ([]byte, error) {
	stamp, err := t.stamp.of(cred.Certificate)
	if err != nil {
		return nil, fmt.Errorf("routing: router stamp: %w", err)
	}
	if stamp == nil {
		return nil, nil
	}
	return stamp.AllowlistDigest, nil
}

// NewTransports returns an empty cache.
func NewTransports(cfg TransportConfig) *Transports {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	t := &Transports{cfg: cfg}
	t.gen.Store(&transportGen{})
	t.stamp.log = cfg.Logger
	if cfg.Allowlist != nil {
		t.entries = &entryDocs{src: cfg.Allowlist}
	}
	return t
}

// For returns b's unpinned transport, building it on first use.
func (t *Transports) For(b routes.Backend) *http.Transport {
	return t.poolForTrackedDigest(b, false).Transport
}

// ForRouterDigest selects a pinned workload pool for a binding or header,
// refusing a pool tagged with another digest. Address backends share one pool.
func (t *Transports) ForRouterDigest(b routes.Backend, routerDigest string) (*http.Transport, bool) {
	p := t.poolForTrackedDigest(b, true)
	if p.workload && p.routerDigest != routerDigest {
		return nil, false
	}
	return p.Transport, true
}

func (t *Transports) poolForTrackedDigest(b routes.Backend, pinned bool) pooled {
	key := poolKey{backend: backendKey(b), pinned: pinned && b.Workload != ""}
	gen := t.gen.Load()
	if !gen.expired() {
		if v, ok := gen.pools.Load(key); ok {
			return v.(pooled)
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	gen = t.gen.Load()
	// Pooled connections skip the handshake, so none outlives the leaf it
	// presented. A new dial reads the published leaf, and an expired one
	// refuses it.
	if gen.expired() {
		gen = t.retireLocked(false, gen.caDigest, gen.routerDigest, gen.routerDigestKnown)
	}
	if v, ok := gen.pools.Load(key); ok {
		return v.(pooled)
	}
	p := pooled{
		Transport:    t.build(b, key.pinned, gen.routerDigest, gen.routerDigestKnown),
		backend:      b,
		workload:     b.Workload != "",
		routerDigest: gen.routerDigest,
	}
	gen.pools.Store(key, p)
	return p
}

// Retain drops the transports of backends m does not name, and of agent
// backends no pattern of m gives or discovery no longer reports at their
// address, and closes their idle connections. A request still routed by the
// previous manifest rebuilds its transport on demand; the next successful
// poll drops it again.
func (t *Transports) Retain(m *routes.Manifest) {
	keep := map[string]bool{}
	for _, h := range m.Hosts {
		for _, r := range h.Routes {
			keep[backendKey(r.Backend)] = true
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	gen := t.gen.Load()
	gen.pools.Range(func(k, v any) bool {
		key, tr := k.(poolKey), v.(pooled)
		if b := tr.backend; b.AgentLabel != "" {
			given := slices.ContainsFunc(m.Patterns, func(p routes.Pattern) bool { return p.Workload == b.Workload && p.Port == b.AgentPort })
			addr, found := t.cfg.Agents.Lookup(b.AgentLabel, b.AgentPort)
			keep[key.backend] = given && found && addr == b.Address
		}
		if !keep[key.backend] {
			gen.pools.Delete(key)
			tr.CloseIdleConnections()
		}
		return true
	})
}

func backendKey(b routes.Backend) string {
	return strings.Join([]string{b.Address, b.Workload, b.AgentLabel, b.ServerName, b.CA}, "\x00")
}

func (t *Transports) build(b routes.Backend, pinned bool, routerDigest string, digestKnown bool) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: handshakeTimeout,
		IdleConnTimeout:     idleConnTimeout,
		MaxIdleConnsPerHost: 32,
		// No ResponseHeaderTimeout: a non-streaming LLM response sends its
		// headers only when generation ends. The proxy bounds the request.
	}
	if b.Workload != "" {
		transport.DialTLSContext = t.dialWorkload(b.Workload, b.AgentLabel, routerDigest, digestKnown, pinned, dialer)
		return transport
	}
	// A fresh pool, never nil: a nil RootCAs means the system roots.
	pool := x509.NewCertPool()
	for _, c := range b.Anchors() {
		pool.AddCert(c)
	}
	config := &tls.Config{
		MinVersion:           tls.VersionTLS12, //nolint:forbidigo // an address backend is the operator's own server, which may speak only TLS 1.2
		NextProtos:           []string{"http/1.1"},
		GetClientCertificate: t.clientCertificate,
		RootCAs:              pool,
		ServerName:           b.ServerName,
		VerifyConnection:     t.refuseMeshAnchor,
		// No ClientSessionCache: a resumed session skips verification.
	}
	transport.DialTLSContext = dialAddress(config, dialer)
	return transport
}

// dialAddress reaches an address backend under its route's own CA and name.
// It does what net/http does with a TLSClientConfig, and marks a failed dial
// and a failed handshake for the stage that backendFailure logs.
func dialAddress(config *tls.Config, dialer *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errBackendDial, err)
		}
		handshake, cancel := context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		client := tls.Client(conn, config)
		if err := client.HandshakeContext(handshake); err != nil {
			conn.Close()
			return nil, fmt.Errorf("%w: %w", errBackendHandshake, err)
		}
		return client, nil
	}
}

// dialWorkload reaches a workload backend as a mesh client of the member
// behind it: the mesh profile's chain path authenticates the peer against the
// published mesh CA, and the route's workload name is required of it before
// any request is written, and so is the agent label of a pattern route. The
// pod's ruleset leaves this identity's connections uncaptured, so this
// handshake is the one that crosses the pod boundary, to a member pod or to a
// pod CVM's published endpoint alike. A renewed digest retires the pools; only pinned
// dials are refused. Unpinned dials complete under the generation they read.
func (t *Transports) dialWorkload(
	workload string,
	agentLabel string,
	routerDigest string,
	digestKnown bool,
	pinned bool,
	dialer *net.Dialer,
) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		// Per connection: one resolution of what get-cert publishes, and a
		// backend is dialled far less often than it is used.
		var stamped []byte
		dialConfig, dialDigest, err := t.meshClientConfig(workload, agentLabel, &stamped)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errRouterCredential, err)
		}
		digestChanged := string(dialDigest) != routerDigest
		if digestChanged && (pinned || digestKnown) {
			if err := t.syncRouterDigest(); err != nil {
				return nil, fmt.Errorf("%w: %w", errRouterCredential, err)
			}
			if pinned {
				return nil, errRouterRenewed
			}
		}
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errBackendDial, err)
		}
		handshake, cancel := context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		mesh := tls.Client(conn, dialConfig)
		if err := mesh.HandshakeContext(handshake); err != nil {
			conn.Close()
			return nil, fmt.Errorf("%w: %w", errBackendHandshake, err)
		}
		if stamped != nil {
			if err := t.entries.sameEntry(handshake, workload, stamped, dialDigest); err != nil {
				mesh.Close()
				return nil, fmt.Errorf("%w: %w", errBackendDigestMismatch, err)
			}
		}
		return mesh, nil
	}
}

// meshClientConfig is the armTLS mesh client configuration for one workload
// backend, built on one published generation: the leaf it presents, the CA it
// trusts and the allowlist digest it checks against are the ones published
// together. A peer stamped under another digest whose entry is left to compare
// gets its digest written to stamped.
func (t *Transports) meshClientConfig(workload, agentLabel string, stamped *[]byte) (*tls.Config, []byte, error) {
	cred, err := t.cfg.MeshIdentity()
	if err != nil {
		return nil, nil, fmt.Errorf("routing: mesh credential: %w", err)
	}
	// Trust Authority publishes the one mesh CA its members are verified against.
	if len(cred.MeshCAs) != 1 {
		return nil, nil, fmt.Errorf("routing: mesh CA bundle holds %d certificates, want one", len(cred.MeshCAs))
	}
	digest, err := t.routerDigestOf(cred)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errRouterStampDamaged, err)
	}
	cfg, _, err := armtls.NewMeshClientTLSConfig(&armtls.MeshConfig{
		CertProvider: routerLeaf{cert: cred.Certificate},
		MeshCA:       cred.MeshCAs[0],
		AcceptPeer:   t.acceptWorkload(workload, agentLabel, digest, stamped),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("routing: mesh client for workload %q: %w", workload, err)
	}
	t.presented(cred)
	return cfg, digest, nil
}

// clientCertificate implements tls.Config.GetClientCertificate from the
// published generation.
func (t *Transports) clientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	cred, err := t.cfg.MeshIdentity()
	if err != nil {
		return nil, err
	}
	t.presented(cred)
	return cred.Certificate, nil
}

// presented records that a handshake presents cred's leaf.
func (t *Transports) presented(cred MeshCredential) {
	if cred.Certificate == nil || cred.Certificate.Leaf == nil {
		return
	}
	expiry := cred.Certificate.Leaf.NotAfter
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gen.Load().setLeafExpiryLocked(expiry)
}

// meshCAs are the CAs of the published generation.
func (t *Transports) meshCAs() ([]*x509.Certificate, error) {
	cred, err := t.cfg.MeshIdentity()
	if err != nil {
		return nil, err
	}
	return cred.MeshCAs, nil
}

// acceptWorkload fails the handshake unless the peer the chain path
// authenticated is the workload the signed route names (B1), stamped under
// the router's own allowlist digest (B8). A leaf Trust Authority stamped no workload on
// names none, and is refused with the rest. For a pattern route, agentLabel
// is set, and the peer's client document digest must have that label. With an allowlist history, a peer
// stamped under another digest passes the handshake with its digest written to
// stamped: the dial then compares its entry with the router's, which needs a
// fetch the handshake callback cannot bound.
func (t *Transports) acceptWorkload(workload, agentLabel string, routerDigest []byte, stamped *[]byte) func(armtls.Peer) error {
	router := "with no router allowlist digest"
	if routerDigest != nil {
		router = fmt.Sprintf("under router allowlist digest %x", routerDigest)
	}
	return func(peer armtls.Peer) error {
		if peer.WorkloadName == "" {
			return fmt.Errorf("routing: backend leaf carries no matched-workload stamp and no allowlist digest, and this route names %q %s", workload, router)
		}
		if peer.WorkloadName != workload {
			return fmt.Errorf("routing: backend leaf names workload %q under allowlist digest %x, and this route names %q %s", peer.WorkloadName, peer.AllowlistDigest, workload, router)
		}
		if agentLabel != "" {
			if peer.ClientDocumentDigest == nil {
				return fmt.Errorf("routing: backend leaf carries no client document digest, and this route names agent %s", agentLabel)
			}
			if got := armtls.AgentLabel(peer.ClientDocumentDigest); got != agentLabel {
				return fmt.Errorf("routing: backend leaf names agent %s, and this route names agent %s", got, agentLabel)
			}
		}
		if routerDigest == nil {
			return nil // B9: an unstamped router binds no policy digest
		}
		if bytes.Equal(peer.AllowlistDigest, routerDigest) {
			return nil
		}
		if t.entries == nil {
			return fmt.Errorf("%w: workload %q is stamped under %x, and the router's is %x", errBackendDigestMismatch, workload, peer.AllowlistDigest, routerDigest)
		}
		// Never nil, so an unstamped digest fails the entry check.
		*stamped = append([]byte{}, peer.AllowlistDigest...)
		return nil
	}
}

// refuseMeshAnchor fails an address backend whose verified chain holds a
// current mesh CA or a certificate one signed. Accept rejects such a ca at
// apply time; this covers a mesh CA rotated in after the manifest was applied
// (B3).
func (t *Transports) refuseMeshAnchor(cs tls.ConnectionState) error {
	cas, err := t.meshCAs()
	if err != nil {
		return fmt.Errorf("routing: mesh CA bundle: %w", err)
	}
	for _, chain := range cs.VerifiedChains {
		for _, c := range chain {
			for _, ca := range cas {
				if c.Equal(ca) || bytes.Equal(c.RawSubjectPublicKeyInfo, ca.RawSubjectPublicKeyInfo) || c.CheckSignatureFrom(ca) == nil {
					return errors.New("routing: address backend chains to a mesh CA")
				}
			}
		}
	}
	return nil
}

// RouterDigest is the router stamp's allowlist digest as last read, empty for
// none. A nil Transports, which dials no workload, has none.
func (t *Transports) RouterDigest() string {
	digest, _ := t.knownRouterDigest()
	return digest
}

// knownRouterDigest is RouterDigest and whether any read has set it.
func (t *Transports) knownRouterDigest() (string, bool) {
	if t == nil {
		return "", false
	}
	gen := t.gen.Load()
	return gen.routerDigest, gen.routerDigestKnown
}

// dropMeshPools retires every transport when the mesh CA bundle changed since
// the last call or cannot be read, and every workload transport when the
// router stamp's allowlist digest changed (B10). Pooled connections skip the
// handshake, and a connection in flight returns to its pool after
// CloseIdleConnections, so new requests get fresh transports while the old
// ones drain.
func (t *Transports) dropMeshPools() error {
	cred, err := t.cfg.MeshIdentity()
	if err != nil {
		t.retireAfterFailedRead()
		return err
	}
	t.retireChanged(cred)
	return nil
}

// syncRouterDigest refreshes credentials for handshakes, bound requests and
// dials. An unreadable credential leaves the pools intact.
func (t *Transports) syncRouterDigest() error {
	cred, err := t.cfg.MeshIdentity()
	if err != nil {
		return fmt.Errorf("routing: mesh credential: %w", err)
	}
	t.retireChanged(cred)
	return nil
}

// retireAfterFailedRead retires every transport and keeps the router digest:
// bound sessions are not refused for a read failure, and dials fail on it.
func (t *Transports) retireAfterFailedRead() {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := t.gen.Load()
	// Zero caDigest so the next good read differs and retires pools again.
	t.retireLocked(false, [sha256.Size]byte{}, old.routerDigest, old.routerDigestKnown)
}

// retireChanged retires every transport when cred's mesh CA bundle changed,
// else the workload ones when its router digest changed.
func (t *Transports) retireChanged(cred MeshCredential) {
	var caDigest [sha256.Size]byte
	h := sha256.New()
	for _, ca := range cred.MeshCAs {
		h.Write(ca.Raw)
	}
	h.Sum(caDigest[:0])
	// An unstamped router tracks the empty digest. A damaged stamp tracks a
	// value no leaf can carry, so the next good read counts as a change.
	rawDigest, err := t.routerDigestOf(cred)
	if err != nil {
		rawDigest = []byte(damagedRouterStamp)
	}
	if cur := t.gen.Load(); cur.routerDigestKnown && cur.caDigest == caDigest && cur.routerDigest == string(rawDigest) {
		return
	}
	digest := string(rawDigest)
	t.mu.Lock()
	defer t.mu.Unlock()
	old := t.gen.Load()
	if !old.routerDigestKnown || caDigest != old.caDigest {
		t.retireLocked(false, caDigest, digest, true)
		return
	}
	if digest != old.routerDigest {
		t.retireLocked(true, old.caDigest, digest, true)
	}
}

// retireLocked publishes a new generation without the retired transports (only
// workload ones if workloadOnly) and closes their idle connections. Caller holds t.mu.
func (t *Transports) retireLocked(workloadOnly bool, caDigest [sha256.Size]byte, routerDigest string, routerDigestKnown bool) *transportGen {
	old := t.gen.Load()
	next := &transportGen{
		caDigest:          caDigest,
		routerDigest:      routerDigest,
		routerDigestKnown: routerDigestKnown,
	}
	if workloadOnly {
		next.leafExpiry.Store(old.leafExpiry.Load())
	}
	var retired []*http.Transport
	old.pools.Range(func(k, v any) bool {
		p := v.(pooled)
		if workloadOnly && !p.workload {
			next.pools.Store(k, p)
			return true
		}
		old.pools.Delete(k)
		retired = append(retired, p.Transport)
		return true
	})
	t.gen.Store(next)
	for _, tr := range retired {
		tr.CloseIdleConnections()
	}
	return next
}
