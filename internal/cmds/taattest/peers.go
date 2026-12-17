package taattest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
)

const (
	// replicaTagBytes lead every session ID a replica issues.
	replicaTagBytes = 4
	// peerRefreshInterval paces the peer set's refresh; a request for a tag no
	// known peer has asks for one sooner, no closer than peerRefreshGap to
	// the last.
	peerRefreshInterval = 10 * time.Second
	peerRefreshGap      = time.Second
	// peerQueryTimeout bounds one peer lookup and each tag query.
	peerQueryTimeout = 5 * time.Second
	// maxPeers bounds the addresses one lookup may name.
	maxPeers = 64
	// peerPatience is how long a silent peer, or a failing lookup, keeps a
	// tag miss at 503. Past it, a session no answering replica owns gets 401,
	// so its holder attests again instead of retrying forever.
	peerPatience = 30 * time.Second
)

// replicaTag names the replica that issued a session.
type replicaTag [replicaTagBytes]byte

func (t replicaTag) String() string { return hex.EncodeToString(t[:]) }

var (
	// errNoOwner: every peer's tag is known and none is the one asked for.
	errNoOwner = errors.New("no replica owns the session")
	// errOwnerUnknown: some peer's tag, or the peer set itself, has been
	// unknown for less than peerPatience.
	errOwnerUnknown = errors.New("the replica that owns the session is not known yet")
)

// tagResponse is the body of GET /relay/tag.
type tagResponse struct {
	Tag string `json:"tag"`
}

// peerState is the tag a peer address answered in the last refresh. A peer
// that did not answer has no known tag: it may have restarted under another.
type peerState struct {
	tag   replicaTag
	known bool
	// silentSince is when the peer stopped answering.
	silentSince time.Time
}

// peerSet is the other replicas of this router, by address, and the tag each
// answered. It is safe for concurrent use.
type peerSet struct {
	host, port string
	self       replicaTag
	lookup     func(ctx context.Context, host string) ([]netip.Addr, error)
	client     *http.Client
	log        *slog.Logger
	every, gap time.Duration
	patience   time.Duration

	// wake asks run for a refresh.
	wake chan struct{}

	mu    sync.Mutex
	peers map[netip.Addr]peerState
	// lookupFailedSince is when lookups started failing, zero while they
	// succeed. A failed lookup keeps the peer set's addresses.
	lookupFailedSince time.Time
	// started and finished count refreshes; changed is closed and replaced
	// when one finishes.
	started, finished uint64
	changed           chan struct{}
}

// newPeerSet panics on a cfg.Peers that is not HOST:PORT; run checks the flag.
func newPeerSet(cfg *RelayConfig, self replicaTag, client *http.Client, log *slog.Logger) *peerSet {
	host, port, err := net.SplitHostPort(cfg.Peers)
	if err != nil {
		panic("taattest: relay peers: " + err.Error())
	}
	lookup := cfg.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	return &peerSet{
		host:     host,
		port:     port,
		self:     self,
		lookup:   lookup,
		client:   client,
		log:      log,
		every:    peerRefreshInterval,
		gap:      peerRefreshGap,
		patience: peerPatience,
		wake:     make(chan struct{}, 1),
		peers:    map[netip.Addr]peerState{},
		changed:  make(chan struct{}),
	}
}

// run refreshes the peer set every interval and when find asks, until ctx is
// cancelled.
func (p *peerSet) run(ctx context.Context) {
	ticker := time.NewTicker(p.every)
	defer ticker.Stop()
	for {
		p.refresh(ctx)
		last := time.Now()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-p.wake:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(last.Add(p.gap))):
		}
	}
}

// find returns the address of the peer whose tag is tag. When no known peer
// has it, find waits for a refresh that starts after it was called and asks
// again: errNoOwner then means no peer that answered in the last refresh has
// the tag, and none has been silent, nor the lookup failing, for less than
// the set's patience; errOwnerUnknown that one has.
func (p *peerSet) find(ctx context.Context, tag replicaTag) (string, error) {
	p.mu.Lock()
	if addr, ok := p.ownerLocked(tag); ok {
		p.mu.Unlock()
		return addr, nil
	}
	after := p.started
	select {
	case p.wake <- struct{}{}:
	default:
	}
	for p.finished <= after {
		changed := p.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-changed:
		}
		p.mu.Lock()
	}
	defer p.mu.Unlock()
	if addr, ok := p.ownerLocked(tag); ok {
		return addr, nil
	}
	now := time.Now()
	if p.waiting(p.lookupFailedSince, now) {
		return "", errOwnerUnknown
	}
	for _, peer := range p.peers {
		if p.waiting(peer.silentSince, now) {
			return "", errOwnerUnknown
		}
	}
	return "", errNoOwner
}

// waiting reports whether something unknown since since may still turn up.
func (p *peerSet) waiting(since, now time.Time) bool {
	return !since.IsZero() && now.Sub(since) < p.patience
}

func (p *peerSet) ownerLocked(tag replicaTag) (string, bool) {
	for addr, peer := range p.peers {
		if peer.known && peer.tag == tag {
			return net.JoinHostPort(addr.String(), p.port), true
		}
	}
	return "", false
}

// refresh resolves the peer set and asks every address for its tag. When the
// lookup fails it asks the addresses it had.
func (p *peerSet) refresh(ctx context.Context) {
	p.mu.Lock()
	p.started++
	// This refresh answers every find waiting so far.
	select {
	case <-p.wake:
	default:
	}
	previous := p.peers
	p.mu.Unlock()

	addrs, err := p.resolve(ctx)
	if err != nil {
		p.log.Warn("relay peer lookup failed; keeping the previous peer set", "peers", p.host, "error", err)
		addrs = make([]netip.Addr, 0, len(previous))
		for addr := range previous {
			addrs = append(addrs, addr)
		}
	}
	peers := p.askTags(ctx, addrs, previous)

	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case err == nil:
		p.lookupFailedSince = time.Time{}
	case p.lookupFailedSince.IsZero():
		p.lookupFailedSince = time.Now()
	}
	p.peers = peers
	p.finished = p.started
	close(p.changed)
	p.changed = make(chan struct{})
}

// resolve returns the addresses the peer name resolves to, less this pod's
// own: a replica dialling itself would reach its relay listener without the
// mesh endpoint that speaks armTLS.
func (p *peerSet) resolve(ctx context.Context) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, peerQueryTimeout)
	defer cancel()
	addrs, err := p.lookup(ctx, p.host)
	if err != nil {
		return nil, err
	}
	own, err := ownAddresses()
	if err != nil {
		// Without them this replica may count itself as a silent peer.
		p.log.Warn("cannot list this pod's addresses", "error", err)
	}
	peers := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !own[addr] && len(peers) < maxPeers {
			peers = append(peers, addr)
		}
	}
	if len(addrs) > maxPeers {
		p.log.Warn("relay peer lookup names more addresses than are queried", "peers", p.host, "addresses", len(addrs), "queried", maxPeers)
	}
	return peers, nil
}

// askTags asks addrs for their tags, and leaves out an address whose mesh leaf
// shows it is not a replica of this router.
func (p *peerSet) askTags(ctx context.Context, addrs []netip.Addr, previous map[netip.Addr]peerState) map[netip.Addr]peerState {
	type answer struct {
		addr netip.Addr
		tag  replicaTag
		err  error
	}
	answers := make(chan answer, len(addrs))
	for _, addr := range addrs {
		go func() {
			tag, err := p.askTag(ctx, addr)
			answers <- answer{addr: addr, tag: tag, err: err}
		}()
	}
	peers := make(map[netip.Addr]peerState, len(addrs))
	for range addrs {
		a := <-answers
		switch {
		case errors.Is(a.err, routing.ErrNotReplica):
			p.log.Info("relay peer is not a replica of this router", "addr", a.addr, "error", a.err)
		case a.err != nil:
			p.log.Debug("relay peer did not give its tag", "addr", a.addr, "error", a.err)
			silentSince := previous[a.addr].silentSince
			if silentSince.IsZero() {
				silentSince = time.Now()
			}
			peers[a.addr] = peerState{silentSince: silentSince}
		case a.tag != p.self:
			peers[a.addr] = peerState{tag: a.tag, known: true}
		}
	}
	return peers
}

func (p *peerSet) askTag(ctx context.Context, addr netip.Addr) (replicaTag, error) {
	ctx, cancel := context.WithTimeout(ctx, peerQueryTimeout)
	defer cancel()
	url := "http://" + net.JoinHostPort(addr.String(), p.port) + relayTagPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return replicaTag{}, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return replicaTag{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return replicaTag{}, fmt.Errorf("status %d", resp.StatusCode)
	}
	var body tagResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<10)).Decode(&body); err != nil {
		return replicaTag{}, err
	}
	return parseReplicaTag(body.Tag)
}

func parseReplicaTag(s string) (replicaTag, error) {
	var tag replicaTag
	if len(s) == 2*replicaTagBytes {
		if _, err := hex.Decode(tag[:], []byte(s)); err == nil && tag.String() == s {
			return tag, nil
		}
	}
	return replicaTag{}, fmt.Errorf("tag %q is not %d lower-case hex characters", s, 2*replicaTagBytes)
}

// ownAddresses are the addresses of this pod's interfaces.
func ownAddresses() (map[netip.Addr]bool, error) {
	own := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return own, err
	}
	for _, a := range addrs {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil {
			own[prefix.Addr().Unmap()] = true
		}
	}
	return own, nil
}
