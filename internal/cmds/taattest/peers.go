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
)

// replicaTag names the replica that issued a session.
type replicaTag [replicaTagBytes]byte

func (t replicaTag) String() string { return hex.EncodeToString(t[:]) }

var (
	// errNoOwner: every peer's tag is known and none is the one asked for.
	errNoOwner = errors.New("no replica owns the session")
	// errOwnerUnknown: some peer's tag, or the peer set itself, is not
	// current.
	errOwnerUnknown = errors.New("the replica that owns the session is not known yet")
)

// tagResponse is the body of GET /relay/tag.
type tagResponse struct {
	Tag string `json:"tag"`
}

// peerState is the tag a peer address last answered, and whether it answered
// in the last refresh. A peer that did not may have restarted under another
// tag.
type peerState struct {
	tag     replicaTag
	known   bool
	current bool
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

	// wake asks run for a refresh.
	wake chan struct{}

	mu    sync.Mutex
	peers map[netip.Addr]peerState
	// lookupFailed is true while the last lookup failed, which leaves the
	// peer set as it was.
	lookupFailed bool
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
		host:    host,
		port:    port,
		self:    self,
		lookup:  lookup,
		client:  client,
		log:     log,
		every:   peerRefreshInterval,
		gap:     peerRefreshGap,
		wake:    make(chan struct{}, 1),
		peers:   map[netip.Addr]peerState{},
		changed: make(chan struct{}),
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
// again: errNoOwner then means every peer answered its tag in the last
// refresh, errOwnerUnknown that some did not.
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
	if p.lookupFailed {
		return "", errOwnerUnknown
	}
	for _, peer := range p.peers {
		if !peer.current {
			return "", errOwnerUnknown
		}
	}
	return "", errNoOwner
}

func (p *peerSet) ownerLocked(tag replicaTag) (string, bool) {
	for addr, peer := range p.peers {
		if peer.known && peer.tag == tag {
			return net.JoinHostPort(addr.String(), p.port), true
		}
	}
	return "", false
}

// refresh resolves the peer set and asks every address for its tag. An
// address keeps the tag it last gave while it does not answer.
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

	var peers map[netip.Addr]peerState
	addrs, err := p.resolve(ctx)
	if err == nil {
		peers = p.askTags(ctx, addrs, previous)
	} else {
		p.log.Warn("relay peer lookup failed; keeping the previous peer set", "peers", p.host, "error", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.lookupFailed = err != nil
	if err == nil {
		p.peers = peers
	}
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
	own := ownAddresses()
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
		case a.err != nil:
			p.log.Debug("relay peer did not give its tag", "addr", a.addr, "error", a.err)
			peer := previous[a.addr]
			peer.current = false
			peers[a.addr] = peer
		case a.tag != p.self:
			peers[a.addr] = peerState{tag: a.tag, known: true, current: true}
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
func ownAddresses() map[netip.Addr]bool {
	own := map[netip.Addr]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return own
	}
	for _, a := range addrs {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil {
			own[prefix.Addr().Unmap()] = true
		}
	}
	return own
}
