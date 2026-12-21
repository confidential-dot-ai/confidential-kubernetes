package taattest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// relayPeers is the name every test replica's peer set resolves.
const relayPeers = "router-relay.test:9000"

// relayNet stands in for the cluster: the addresses relayPeers resolves to,
// and the listener each address reaches.
type relayNet struct {
	mu        sync.Mutex
	listeners map[netip.Addr]string
	answer    []netip.Addr
	// lookupFails fails every lookup; handshakeFails every mesh handshake.
	lookupFails, handshakeFails bool
}

func (n *relayNet) set(field *bool, v bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	*field = v
}

func newRelayNet() *relayNet {
	return &relayNet{listeners: map[netip.Addr]string{}}
}

func (n *relayNet) lookup(context.Context, string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.lookupFails {
		return nil, errors.New("server misbehaving")
	}
	return append([]netip.Addr(nil), n.answer...), nil
}

// dial reaches the listener behind addr's host, and refuses an address that
// has none.
func (n *relayNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	listener, err := n.listenerAt(addr)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	handshakeFails := n.handshakeFails
	n.mu.Unlock()
	conn, err := (&net.Dialer{}).DialContext(ctx, network, listener)
	if err != nil || !handshakeFails {
		return conn, err
	}
	// A plain HTTP listener fails a TLS handshake, as a peer that is no mesh
	// member fails the mesh one.
	defer conn.Close()
	err = tls.Client(conn, &tls.Config{ServerName: "peer"}).HandshakeContext(ctx)
	if err == nil {
		err = errors.New("handshake with a plain HTTP listener succeeded")
	}
	return nil, err
}

// listenerAt is the listener behind addr's host.
func (n *relayNet) listenerAt(addr string) (string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	listener, ok := n.listeners[netip.MustParseAddr(host)]
	if !ok {
		return "", errors.New("connection refused")
	}
	return listener, nil
}

// join puts listener at addr and in the answer.
func (n *relayNet) join(addr netip.Addr, listener string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.listeners[addr] = listener
	n.answer = append(n.answer, addr)
}

// leave takes addr out of the answer.
func (n *relayNet) leave(addr netip.Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i, a := range n.answer {
		if a == addr {
			n.answer = append(n.answer[:i], n.answer[i+1:]...)
			return
		}
	}
}

// relayRouter is testRouter recording each tunnel budget charge and holding
// the count of reservations not yet released.
type relayRouter struct {
	testRouter
	mu      sync.Mutex
	charges []string
	held    int
	// refuse names a client whose charges are refused.
	refuse string
}

func (r *relayRouter) Acquire(client string, _ int64) (func(), bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.charges = append(r.charges, client)
	if client == r.refuse {
		return nil, false
	}
	r.held++
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.held--
	}, true
}

func (r *relayRouter) state() (charges []string, held int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.charges...), r.held
}

// replica is one router replica: its server, front door and relay listener.
type replica struct {
	srv    *Server
	router *relayRouter
	public *httptest.Server
	relay  *httptest.Server
	addr   netip.Addr
	// relayed counts the tunnel requests its relay listener received, and
	// lookups its peer set's lookups.
	relayed atomic.Int32
	lookups atomic.Int32
}

// newReplica starts a replica at addr in n, forwarding to backend, and joins
// it to n.
func newReplica(t *testing.T, n *relayNet, addr string, backend backendFunc) *replica {
	t.Helper()
	return newTunedReplica(t, n, addr, backend, func(*Server) {})
}

// newTunedReplica is newReplica with tune applied to the server before it
// serves.
func newTunedReplica(t *testing.T, n *relayNet, addr string, backend backendFunc, tune func(*Server)) *replica {
	t.Helper()
	identity := writeTestMeshIdentity(t)
	r := &replica{addr: netip.MustParseAddr(addr)}
	r.router = &relayRouter{testRouter: testRouter{State: testRoutes(t).State, backendFunc: backend}}
	r.srv = NewServer(Config{
		Routes:               r.router,
		Evidence:             fixedEvidence{},
		FrontDoorMode:        types.FrontDoorModeTA,
		MeshIdentityCertFile: identity.certFile,
		MeshIdentityKeyFile:  identity.keyFile,
		MeshIdentityCAFile:   identity.caFile,
		Bindings:             NewBindings(),
		Relay: &RelayConfig{
			Peers: relayPeers,
			Dial:  n.dial,
			Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
				r.lookups.Add(1)
				return n.lookup(ctx, host)
			},
		},
	})
	r.srv.peers.every = time.Hour
	r.srv.peers.gap = time.Millisecond
	tune(r.srv)
	r.public = httptest.NewServer(r.srv.Handler())
	t.Cleanup(r.public.Close)
	relay := r.srv.RelayHandler()
	r.relay = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == relayTunnelPath {
			r.relayed.Add(1)
		}
		relay.ServeHTTP(w, req)
	}))
	t.Cleanup(r.relay.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go r.srv.maintain(ctx)
	n.join(r.addr, r.relay.Listener.Addr().String())
	return r
}

// awaitRefresh returns once r's peer set has refreshed after the call.
func (r *replica) awaitRefresh(t *testing.T) {
	t.Helper()
	if _, err := r.srv.peers.find(context.Background(), replicaTag{0xff, 0xff, 0xff, 0xff}); err != nil && !errors.Is(err, errNoOwner) && !errors.Is(err, errOwnerUnknown) {
		t.Fatal(err)
	}
}

// postAs posts a sealed tunnel body to base as the front door names client
// tunnelClientIP.
func postAs(ctx context.Context, t *testing.T, base, session string, body []byte) *http.Response {
	t.Helper()
	return postFrom(ctx, t, base, session, tunnelClientIP, body)
}

// postFrom is postAs for client.
func postFrom(ctx context.Context, t *testing.T, base, session, client string, body []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+tunnelEndpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(sessionHeader, session)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Real-IP", client)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func responseCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	return decodeErr(t, resp).Error
}

// noBackend fails a test whose replica should forward nothing.
func noBackend(t *testing.T) backendFunc {
	return func(*http.Request, types.TunnelRequest) (routing.TunnelResponse, error) {
		t.Error("a replica that does not own the session forwarded a request")
		return respond(http.StatusInternalServerError, ""), nil
	}
}

// TestRelayStreamsTheOwnersResponse: a request for replica A's session sent
// to replica B is answered by A through the relay, and the client opens the
// first body frame before A's backend sends the last.
func TestRelayStreamsTheOwnersResponse(t *testing.T) {
	n := newRelayNet()
	body, backendWrites := io.Pipe()
	a := newReplica(t, n, "192.0.2.1", func(*http.Request, types.TunnelRequest) (routing.TunnelResponse, error) {
		return routing.TunnelResponse{Head: types.TunnelResponseHead{Status: http.StatusOK}, Body: body}, nil
	})
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	sealed := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/events"})
	go func() { _, _ = backendWrites.Write([]byte("data: one\n\n")) }()

	resp := postAs(context.Background(), t, b.public.URL, session, sealed.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("relayed tunnel status = %d, want 200", resp.StatusCode)
	}
	head, rest, err := sealed.OpenResponse(resp.Body)
	if err != nil {
		t.Fatalf("OpenResponse() = %v", err)
	}
	if head.Status != http.StatusOK {
		t.Fatalf("response head = %+v, want status 200", head)
	}
	first := make([]byte, len("data: one\n\n"))
	if _, err := io.ReadFull(rest, first); err != nil || string(first) != "data: one\n\n" {
		t.Fatalf("first event = %q, %v, want it before the backend ends", first, err)
	}
	go func() {
		_, _ = backendWrites.Write([]byte("data: two\n\n"))
		backendWrites.Close()
	}()
	if tail, err := io.ReadAll(rest); err != nil || string(tail) != "data: two\n\n" {
		t.Fatalf("rest of the stream = %q, %v, want the second event", tail, err)
	}
	if got := a.relayed.Load(); got != 1 {
		t.Fatalf("A's relay listener received %d requests, want 1", got)
	}
}

// TestRelayOwnerErasesAnEndedSession: a session that ends after a relayed
// response is erased on its owner.
func TestRelayOwnerErasesAnEndedSession(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", echoBackend)
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	a.srv.mu.Lock()
	entry := a.srv.sessions[session]
	a.srv.mu.Unlock()
	resp := tunnelGET(t, b.public.URL, holder, session)
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK || a.relayed.Load() != 1 {
		t.Fatalf("relayed tunnel = %d after %d relayed requests, want 200 after 1", resp.StatusCode, a.relayed.Load())
	}
	a.srv.endSession(session)
	waitFor(t, "the owner to erase the ended session", func() bool {
		return !sessionOpens(t, a.srv, entry, holder)
	})
}

// TestRelayedDigestRefusalFollowsTheSessionKind: the owner applies the session
// kind to a relayed request. A digest refusal reaches the holder sealed, and
// ends a strict session but not a following one.
func TestRelayedDigestRefusalFollowsTheSessionKind(t *testing.T) {
	tests := []struct {
		name      string
		establish func(*testing.T, string, []byte) (*overenc.Holder, string)
		wantEnded bool
	}{
		{name: "strict", establish: establishSession, wantEnded: true},
		{name: "following", establish: establishFollowingSession},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newRelayNet()
			a := newReplica(t, n, "192.0.2.1", func(*http.Request, types.TunnelRequest) (routing.TunnelResponse, error) {
				return routing.TunnelResponse{}, &routing.BindingChangedError{Code: types.ErrorCodeRouteDigestChanged, RouteDigest: bytes.Repeat([]byte{0x42}, overenc.RouteDigestBytes)}
			})
			b := newReplica(t, n, "192.0.2.2", noBackend(t))
			holder, session := tt.establish(t, a.public.URL, testNonce(t))

			sealed := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"})
			resp := postAs(context.Background(), t, b.public.URL, session, sealed.Body)
			_, _, err := sealed.OpenResponse(resp.Body)
			var refusal *overenc.RefusalError
			if !errors.As(err, &refusal) || refusal.Code != types.ErrorCodeRouteDigestChanged {
				t.Fatalf("relayed OpenResponse() = %v, want a sealed %s", err, types.ErrorCodeRouteDigestChanged)
			}
			if ended := a.srv.storedSession(session) == nil; ended != tt.wantEnded {
				t.Fatalf("owner's session ended = %v, want %v", ended, tt.wantEnded)
			}
			next := tunnelGET(t, b.public.URL, holder, session)
			if tt.wantEnded {
				requireUnsealed(t, "the next relayed request", next, http.StatusUnauthorized, types.ErrorCodeChannelError)
				return
			}
			if next.StatusCode != http.StatusOK || next.Header.Get("Content-Type") != "application/octet-stream" {
				t.Fatalf("next relayed request = HTTP %d %q, want a sealed answer", next.StatusCode, next.Header.Get("Content-Type"))
			}
		})
	}
}

// TestRelayedRequestSharesTheReplayWindow: a sealed request accepted by its
// owner is refused as a replay when it comes again through another replica,
// and the owner's sealed refusal reaches the holder unchanged.
func TestRelayedRequestSharesTheReplayWindow(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", echoBackend)
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	sealed := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"})

	if resp := postAs(context.Background(), t, a.public.URL, session, sealed.Body); resp.StatusCode != http.StatusOK {
		t.Fatalf("first copy status = %d, want 200", resp.StatusCode)
	}
	resp := postAs(context.Background(), t, b.public.URL, session, sealed.Body)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("relayed copy = HTTP %d %q, want a sealed 200 application/octet-stream", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	_, _, err := sealed.OpenResponse(resp.Body)
	var refusal *overenc.RefusalError
	if !errors.As(err, &refusal) || refusal.Status != http.StatusBadRequest || refusal.Code != types.ErrorCodeRequestReplayed {
		t.Fatalf("relayed copy OpenResponse() = %v, want a sealed 400 %s", err, types.ErrorCodeRequestReplayed)
	}
}

// TestRelayPassesTheOwnersUnsealedErrors: a request that fails authentication
// at the owner gets the owner's unsealed 400 through the relay.
func TestRelayPassesTheOwnersUnsealedErrors(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", noBackend(t))
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	body := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body
	body[len(body)-1] ^= 1

	resp := postAs(context.Background(), t, b.public.URL, session, body)
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Content-Type") != "application/json" || responseCode(t, resp) != types.ErrorCodeChannelError {
		t.Fatalf("relayed tampered request = HTTP %d %q, want the owner's 400 %s", resp.StatusCode, resp.Header.Get("Content-Type"), types.ErrorCodeChannelError)
	}
	if got := a.relayed.Load(); got != 1 {
		t.Fatalf("A's relay listener received %d requests, want 1", got)
	}
}

// TestRelayListenerRefusesASessionItDoesNotHold: a relayed request for a
// session the owner does not hold gets 401 and goes no further, even when
// its tag names another replica.
func TestRelayListenerRefusesASessionItDoesNotHold(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", noBackend(t))
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	b.awaitRefresh(t)

	for name, tag := range map[string]replicaTag{"its own tag": a.srv.tag, "another replica's tag": b.srv.tag} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, a.relay.URL+relayTunnelPath, strings.NewReader("sealed"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(sessionHeader, sessionIDWithTag(t, tag))
			req.Header.Set("X-Real-IP", tunnelClientIP)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized || responseCode(t, resp) != types.ErrorCodeChannelError {
				t.Fatalf("relayed request = %d, want 401 %s", resp.StatusCode, types.ErrorCodeChannelError)
			}
		})
	}
	if got := b.relayed.Load(); got != 0 {
		t.Fatalf("B's relay listener received %d requests, want none", got)
	}
}

// sessionIDWithTag is a well-formed session ID tag issued.
func sessionIDWithTag(t *testing.T, tag replicaTag) string {
	t.Helper()
	id := make([]byte, overenc.SessionIDBytes)
	copy(id, tag[:])
	copy(id[replicaTagBytes:], testNonce(t))
	return base64.RawURLEncoding.EncodeToString(id)
}

// TestRelayRefusesSessionsNoReplicaOwns pins the answers to a session this
// replica does not hold and no known peer does.
func TestRelayRefusesSessionsNoReplicaOwns(t *testing.T) {
	tests := []struct {
		name       string
		session    func(self *replica) string
		silentPeer bool
		wantStatus int
		wantCode   string
		wantSeries string
	}{
		{
			name:       "own tag",
			session:    func(self *replica) string { return sessionIDWithTag(t, self.srv.tag) },
			wantStatus: http.StatusUnauthorized,
			wantCode:   types.ErrorCodeChannelError,
			wantSeries: refusalSeries("session", "unknown_session"),
		},
		{
			name:       "malformed session ID",
			session:    func(*replica) string { return "not-a-session" },
			wantStatus: http.StatusUnauthorized,
			wantCode:   types.ErrorCodeChannelError,
			wantSeries: refusalSeries("session", "unknown_session"),
		},
		{
			name:       "no peer has the tag, every tag known",
			session:    func(*replica) string { return sessionIDWithTag(t, replicaTag{1, 2, 3, 4}) },
			wantStatus: http.StatusUnauthorized,
			wantCode:   types.ErrorCodeChannelError,
			wantSeries: refusalSeries("relay", "unknown_session"),
		},
		{
			name:       "no known peer has the tag, one peer silent",
			session:    func(*replica) string { return sessionIDWithTag(t, replicaTag{1, 2, 3, 4}) },
			silentPeer: true,
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   types.ErrorCodeTunnelBusy,
			wantSeries: refusalSeries("relay", "owner_unknown"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := newRelayNet()
			self := newReplica(t, n, "192.0.2.1", noBackend(t))
			newReplica(t, n, "192.0.2.2", noBackend(t))
			if tc.silentPeer {
				n.mu.Lock()
				n.answer = append(n.answer, netip.MustParseAddr("192.0.2.9"))
				n.mu.Unlock()
			}

			resp := postAs(context.Background(), t, self.public.URL, tc.session(self), []byte("sealed"))
			if resp.StatusCode != tc.wantStatus || responseCode(t, resp) != tc.wantCode {
				t.Fatalf("tunnel = %d, want %d %s", resp.StatusCode, tc.wantStatus, tc.wantCode)
			}
			if got, want := refusalsCounted(t, self.srv), map[string]float64{tc.wantSeries: 1}; !maps.Equal(got, want) {
				t.Errorf("refusals counted = %v, want %v", got, want)
			}
		})
	}
}

// TestRelayForgetsAPeerThatLeft: once a peer leaves the peer set, a request
// for its tag gets 401, not 503.
func TestRelayForgetsAPeerThatLeft(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", echoBackend)
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	if resp := postAs(context.Background(), t, b.public.URL, session, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body); resp.StatusCode != http.StatusOK {
		t.Fatalf("relayed tunnel status = %d, want 200", resp.StatusCode)
	}

	n.leave(a.addr)
	b.awaitRefresh(t)

	resp := postAs(context.Background(), t, b.public.URL, session, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body)
	if resp.StatusCode != http.StatusUnauthorized || responseCode(t, resp) != types.ErrorCodeChannelError {
		t.Fatalf("tunnel after the owner left = %d, want 401 %s", resp.StatusCode, types.ErrorCodeChannelError)
	}
}

// TestRelayFindsAPeerThatJustAppeared: a tag miss refreshes the peer set once
// and relays to the replica the refresh found.
func TestRelayFindsAPeerThatJustAppeared(t *testing.T) {
	n := newRelayNet()
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	b.awaitRefresh(t)
	before := b.lookups.Load()

	a := newReplica(t, n, "192.0.2.1", echoBackend)
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	resp := postAs(context.Background(), t, b.public.URL, session, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("relayed tunnel status = %d, want 200", resp.StatusCode)
	}
	if got := b.lookups.Load() - before; got != 1 {
		t.Fatalf("B's lookups for the miss = %d, want 1", got)
	}
}

// TestRelayClientAddressIsTheFrontDoors: the public tunnel path charges a
// request to the address the router recorded, whatever headers it carries;
// only the relay listener reads X-Real-IP from a non-loopback peer, and the
// public listener does not serve the relay route.
func TestRelayClientAddressIsTheFrontDoors(t *testing.T) {
	t.Parallel()
	budget := &budgetRouter{full: true}
	srv := newTunnelServer(t, budget)
	srv.bindings = NewBindings()
	req := tunnelRequest(liveSession, strings.NewReader("record"))
	req.RemoteAddr = "192.0.2.50:4000"
	req.Header.Set("X-Real-IP", tunnelClientIP)
	srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
	if len(budget.charges) != 1 || budget.charges[0].client != "addr:192.0.2.50" {
		t.Fatalf("charges = %+v, want one to addr:192.0.2.50", budget.charges)
	}

	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, relayTunnelPath, strings.NewReader("record")))
	if w.Code != http.StatusNotFound {
		t.Fatalf("public POST %s = %d, want 404", relayTunnelPath, w.Code)
	}
}

// TestRelayFailures maps the ways a relay to a known owner fails.
func TestRelayFailures(t *testing.T) {
	tests := []struct {
		name           string
		owner          http.HandlerFunc
		handshakeFails bool
		wantStatus     int
		wantCode       string
		wantReason     string
	}{
		{
			name:       "owner refuses connections",
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   types.ErrorCodeTunnelBusy,
			wantReason: "owner_unreachable",
		},
		{
			name:           "owner fails the mesh handshake",
			handshakeFails: true,
			wantStatus:     http.StatusServiceUnavailable,
			wantCode:       types.ErrorCodeTunnelBusy,
			wantReason:     "owner_unreachable",
		},
		{
			name: "owner closes before answering",
			owner: func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				conn, _, err := http.NewResponseController(w).Hijack()
				if err == nil {
					conn.Close()
				}
			},
			wantStatus: http.StatusBadGateway,
			wantCode:   types.ErrorCodeRelayFailed,
			wantReason: "relay_failed",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := newRelayNet()
			b := newReplica(t, n, "192.0.2.2", noBackend(t))
			ownerTag := replicaTag{9, 9, 9, 9}
			owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == relayTagPath {
					writeJSON(w, http.StatusOK, tagResponse{Tag: ownerTag.String()})
					return
				}
				if tc.owner == nil {
					t.Error("the relay reached the owner")
					return
				}
				tc.owner(w, r)
			}))
			t.Cleanup(owner.Close)
			n.join(netip.MustParseAddr("192.0.2.1"), owner.Listener.Addr().String())
			b.awaitRefresh(t)
			n.set(&n.handshakeFails, tc.handshakeFails)
			if tc.owner == nil && !tc.handshakeFails {
				owner.Close()
			}

			resp := postAs(context.Background(), t, b.public.URL, sessionIDWithTag(t, ownerTag), []byte("sealed"))
			if resp.StatusCode != tc.wantStatus || responseCode(t, resp) != tc.wantCode {
				t.Fatalf("relayed tunnel = %d, want %d %s", resp.StatusCode, tc.wantStatus, tc.wantCode)
			}
			// The handler flushes its answer before it releases the budget.
			waitFor(t, "B to release its tunnel reservation", func() bool {
				_, held := b.router.state()
				return held == 0
			})
			if got, want := refusalsCounted(t, b.srv), map[string]float64{refusalSeries("relay", tc.wantReason): 1}; !maps.Equal(got, want) {
				t.Errorf("refusals counted = %v, want %v", got, want)
			}
			awaitSample(t, inFlightSeries("relay"), 0, b.srv.metrics)
		})
	}
}

// TestRelayRefusalOutlivesASlowUpload: an upload that outlasts the write
// deadline set before it still gets the 503 for an owner that cannot be
// reached.
func TestRelayRefusalOutlivesASlowUpload(t *testing.T) {
	const ioTimeout = 200 * time.Millisecond
	n := newRelayNet()
	b := newTunedReplica(t, n, "192.0.2.2", noBackend(t), func(s *Server) { s.cfg.TunnelIOTimeout = ioTimeout })
	ownerTag := replicaTag{9, 9, 9, 9}
	owner := joinOwnerStub(t, n, ownerTag, func(http.ResponseWriter, *http.Request) {
		t.Error("the relay reached the owner")
	})
	b.awaitRefresh(t)
	owner.Close()
	upload := &trickleReader{payload: []byte("sealed record"), chunk: 1, pause: ioTimeout / 4}
	req, err := http.NewRequest(http.MethodPost, b.public.URL+tunnelEndpoint, upload)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(upload.payload))
	req.Header.Set(sessionHeader, sessionIDWithTag(t, ownerTag))
	req.Header.Set("X-Real-IP", tunnelClientIP)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("relayed tunnel after a slow upload: %v, want 503", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || responseCode(t, resp) != types.ErrorCodeTunnelBusy {
		t.Fatalf("relayed tunnel after a slow upload = %d, want 503 %s", resp.StatusCode, types.ErrorCodeTunnelBusy)
	}
}

// TestRelayClientDisconnectCancelsTheOwner: a client that leaves mid-stream
// cancels the owner's backend request and both replicas release its budget.
func TestRelayClientDisconnectCancelsTheOwner(t *testing.T) {
	n := newRelayNet()
	cancelled := make(chan struct{})
	a := newReplica(t, n, "192.0.2.1", func(outer *http.Request, _ types.TunnelRequest) (routing.TunnelResponse, error) {
		body, w := io.Pipe()
		go func() {
			for {
				select {
				case <-outer.Context().Done():
					close(cancelled)
					w.CloseWithError(outer.Context().Err())
					return
				case <-time.After(10 * time.Millisecond):
					if _, err := w.Write([]byte("data: tick\n\n")); err != nil {
						return
					}
				}
			}
		}()
		return routing.TunnelResponse{Head: types.TunnelResponseHead{Status: http.StatusOK}, Body: body}, nil
	})
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	sealed := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/events"})

	ctx, leave := context.WithCancel(context.Background())
	resp := postAs(ctx, t, b.public.URL, session, sealed.Body)
	_, rest, err := sealed.OpenResponse(resp.Body)
	if err != nil {
		t.Fatalf("OpenResponse() = %v", err)
	}
	if _, err := io.ReadFull(rest, make([]byte, len("data: tick\n\n"))); err != nil {
		t.Fatalf("first event: %v", err)
	}
	leave()

	select {
	case <-cancelled:
	case <-time.After(10 * time.Second):
		t.Fatal("the owner's backend request was not cancelled")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, heldA := a.router.state()
		_, heldB := b.router.state()
		if heldA == 0 && heldB == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("reservations held after the client left: A %d, B %d, want 0", heldA, heldB)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRelayListenerServesOnlyTheRelay: the relay listener answers 404 to every
// handshake, publication and front-door path.
func TestRelayListenerServesOnlyTheRelay(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", noBackend(t))
	for _, path := range []struct{ method, path string }{
		{http.MethodPost, wellKnownPrefix + "/attest-pq"},
		{http.MethodGet, wellKnownPrefix + "/attest-pq"},
		{http.MethodGet, wellKnownPrefix + "/attest-lb"},
		{http.MethodPost, tunnelEndpoint},
		{http.MethodGet, routes.PublicationPath},
		{http.MethodGet, logPath},
		{http.MethodGet, caEvidencePath},
		{http.MethodGet, "/readyz"},
		{http.MethodGet, "/healthz"},
	} {
		req, err := http.NewRequest(path.method, a.relay.URL+path.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s on the relay listener = %d, want 404", path.method, path.path, resp.StatusCode)
		}
	}
}

// TestRelayOwnerChargesTheForwardedClient: both replicas charge a relayed
// request to the client the front door named, and the owner's in-flight bound
// for that client refuses it.
func TestRelayOwnerChargesTheForwardedClient(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", echoBackend)
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	client := "client:" + tunnelClientIP

	if resp := postAs(context.Background(), t, b.public.URL, session, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body); resp.StatusCode != http.StatusOK {
		t.Fatalf("relayed tunnel status = %d, want 200", resp.StatusCode)
	}
	for name, r := range map[string]*replica{"owner": a, "relaying replica": b} {
		if charges, _ := r.router.state(); len(charges) != 1 || charges[0] != client {
			t.Errorf("%s charges = %v, want one to %s", name, charges, client)
		}
	}

	a.router.mu.Lock()
	a.router.refuse = client
	a.router.mu.Unlock()
	resp := postAs(context.Background(), t, b.public.URL, session, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body)
	if resp.StatusCode != http.StatusServiceUnavailable || responseCode(t, resp) != types.ErrorCodeTunnelBusy {
		t.Fatalf("relayed tunnel over the owner's bound = %d, want 503 %s", resp.StatusCode, types.ErrorCodeTunnelBusy)
	}
}

// TestSessionIDsCarryTheReplicaTag: every session a replica issues starts with
// its tag.
func TestSessionIDsCarryTheReplicaTag(t *testing.T) {
	t.Parallel()
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", echoBackend)
	for range 3 {
		_, session := establishSession(t, a.public.URL, testNonce(t))
		raw, err := base64.RawURLEncoding.DecodeString(session)
		if err != nil || len(raw) != overenc.SessionIDBytes || !bytes.HasPrefix(raw, a.srv.tag[:]) {
			t.Fatalf("session ID %x, %v, want %d bytes starting with %s", raw, err, overenc.SessionIDBytes, a.srv.tag)
		}
	}
}

// TestRelayOffKeepsTheLoneReplica: without a relay a session another replica
// issued gets 401, as before.
func TestRelayOffKeepsTheLoneReplica(t *testing.T) {
	t.Parallel()
	srv := newTunnelServer(t, &budgetRouter{})
	srv.bindings = NewBindings()
	if srv.peers != nil {
		t.Fatal("a server without Relay has a peer set")
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, tunnelRequest(sessionIDWithTag(t, replicaTag{1, 2, 3, 4}), strings.NewReader("record")))
	if w.Code != http.StatusUnauthorized || refusalCode(t, w) != types.ErrorCodeChannelError {
		t.Fatalf("tunnel = %d %q, want 401 %s", w.Code, w.Body, types.ErrorCodeChannelError)
	}
}

func TestParseReplicaTag(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		in      string
		want    replicaTag
		wantErr bool
	}{
		{name: "lower-case hex", in: "00ff10ab", want: replicaTag{0x00, 0xff, 0x10, 0xab}},
		{name: "upper-case hex", in: "00FF10AB", wantErr: true},
		{name: "short", in: "00ff10", wantErr: true},
		{name: "long", in: "00ff10ab00", wantErr: true},
		{name: "not hex", in: "00ff10zz", wantErr: true},
		{name: "empty", in: "", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseReplicaTag(tc.in)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("parseReplicaTag(%q) = %s, %v, want %s, error %v", tc.in, got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestCheckRelayFlags(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		port    int
		peers   string
		wantErr bool
	}{
		{name: "off", port: 0, peers: ""},
		{name: "on", port: 8803, peers: "c8s-router-relay.c8s-router.svc.cluster.local:8803"},
		{name: "port without peers", port: 8803, wantErr: true},
		{name: "peers without port", peers: "relay:8803", wantErr: true},
		{name: "peers without a port", port: 8803, peers: "relay", wantErr: true},
		{name: "peers without a host", port: 8803, peers: ":8803", wantErr: true},
		{name: "port out of range", port: 70000, peers: "relay:8803", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRelayFlags(config{relayPort: tc.port, relayPeers: tc.peers})
			if (err != nil) != tc.wantErr {
				t.Fatalf("checkRelayFlags(%d, %q) = %v, want error %v", tc.port, tc.peers, err, tc.wantErr)
			}
		})
	}
}

// TestRelayPeerThatStopsAnsweringIsNotCurrent: a peer that answered its tag
// once and then stops may have restarted under another tag, so a tag no peer
// has gets 503, not 401.
func TestRelayPeerThatStopsAnsweringIsNotCurrent(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", noBackend(t))
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	b.awaitRefresh(t)
	a.relay.Close()

	resp := postAs(context.Background(), t, b.public.URL, sessionIDWithTag(t, replicaTag{1, 2, 3, 4}), []byte("sealed"))
	if resp.StatusCode != http.StatusServiceUnavailable || responseCode(t, resp) != types.ErrorCodeTunnelBusy {
		t.Fatalf("tunnel = %d, want 503 %s", resp.StatusCode, types.ErrorCodeTunnelBusy)
	}
}

// TestRelayedSessionsAreMeteredByTheirOwner: the relaying replica does not
// meter relayed requests per session, so one client's sessions relayed
// through it do not share a bucket there.
func TestRelayedSessionsAreMeteredByTheirOwner(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", echoBackend)
	b := newTunedReplica(t, n, "192.0.2.2", noBackend(t), func(s *Server) {
		s.sessionLimiter = newLimiter(1, 1, 16)
	})

	for range 2 {
		holder, session := establishSession(t, a.public.URL, testNonce(t))
		sealed := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"})
		if resp := postAs(context.Background(), t, b.public.URL, session, sealed.Body); resp.StatusCode != http.StatusOK {
			t.Fatalf("relayed tunnel status = %d, want 200", resp.StatusCode)
		}
	}
}

// TestRelayGivesUpOnASilentPeer: a peer, or the lookup, that stays silent past
// the peer set's patience no longer holds a tag miss at 503, so the holder of
// a session no replica serves attests again.
func TestRelayGivesUpOnASilentPeer(t *testing.T) {
	tests := []struct {
		name       string
		patience   time.Duration
		silence    func(n *relayNet, owner *replica)
		wantStatus int
		wantCode   string
	}{
		{
			name:       "owner silent, within patience",
			patience:   time.Hour,
			silence:    func(_ *relayNet, owner *replica) { owner.relay.Close() },
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   types.ErrorCodeTunnelBusy,
		},
		{
			name:       "owner silent, past patience",
			silence:    func(_ *relayNet, owner *replica) { owner.relay.Close() },
			wantStatus: http.StatusUnauthorized,
			wantCode:   types.ErrorCodeChannelError,
		},
		{
			name:     "lookup failing and owner silent, within patience",
			patience: time.Hour,
			silence: func(n *relayNet, owner *replica) {
				n.set(&n.lookupFails, true)
				owner.relay.Close()
			},
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   types.ErrorCodeTunnelBusy,
		},
		{
			name: "lookup failing and owner silent, past patience",
			silence: func(n *relayNet, owner *replica) {
				n.set(&n.lookupFails, true)
				owner.relay.Close()
			},
			wantStatus: http.StatusUnauthorized,
			wantCode:   types.ErrorCodeChannelError,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := newRelayNet()
			a := newReplica(t, n, "192.0.2.1", echoBackend)
			b := newTunedReplica(t, n, "192.0.2.2", noBackend(t), func(s *Server) { s.peers.patience = tc.patience })
			holder, session := establishSession(t, a.public.URL, testNonce(t))
			b.awaitRefresh(t)
			tc.silence(n, a)
			b.awaitRefresh(t)

			for name, id := range map[string]string{"the silent owner's session": session, "an unknown tag": sessionIDWithTag(t, replicaTag{1, 2, 3, 4})} {
				resp := postAs(context.Background(), t, b.public.URL, id, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body)
				if resp.StatusCode != tc.wantStatus || responseCode(t, resp) != tc.wantCode {
					t.Errorf("tunnel for %s = %d, want %d %s", name, resp.StatusCode, tc.wantStatus, tc.wantCode)
				}
			}
		})
	}
}

// TestRelayKeepsThePeerSetWhenTheLookupFails: a failed lookup keeps the
// addresses the last one gave, so their sessions are still relayed, and a tag
// miss gets 503 rather than 401.
func TestRelayKeepsThePeerSetWhenTheLookupFails(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", echoBackend)
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	b.awaitRefresh(t)
	n.set(&n.lookupFails, true)
	b.awaitRefresh(t)

	if resp := postAs(context.Background(), t, b.public.URL, session, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body); resp.StatusCode != http.StatusOK {
		t.Fatalf("relayed tunnel while the lookup fails = %d, want 200", resp.StatusCode)
	}
	resp := postAs(context.Background(), t, b.public.URL, sessionIDWithTag(t, replicaTag{1, 2, 3, 4}), []byte("sealed"))
	if resp.StatusCode != http.StatusServiceUnavailable || responseCode(t, resp) != types.ErrorCodeTunnelBusy {
		t.Fatalf("tag miss while the lookup fails = %d, want 503 %s", resp.StatusCode, types.ErrorCodeTunnelBusy)
	}
}

// TestPeerSetResolve: the peer set leaves out this pod's own addresses and
// queries at most maxPeers.
func TestPeerSetResolve(t *testing.T) {
	t.Parallel()
	many := make([]netip.Addr, maxPeers+6)
	for i := range many {
		many[i] = netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})
	}
	tests := []struct {
		name   string
		answer []netip.Addr
		want   []netip.Addr
	}{
		{
			name:   "own address left out",
			answer: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.7")},
			want:   []netip.Addr{netip.MustParseAddr("192.0.2.7")},
		},
		{
			name:   "own mapped address left out",
			answer: []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("192.0.2.7")},
			want:   []netip.Addr{netip.MustParseAddr("192.0.2.7")},
		},
		{
			name:   "capped",
			answer: many,
			want:   many[:maxPeers],
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newPeerSet(&RelayConfig{
				Peers:  relayPeers,
				Lookup: func(context.Context, string) ([]netip.Addr, error) { return tc.answer, nil },
			}, replicaTag{}, nil, slog.New(slog.DiscardHandler))
			got, err := p.resolve(context.Background())
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("resolve() = %v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// TestRelayRefusesBeforeLookingForTheOwner: the size check and the in-flight
// budget refuse a request for another replica's session without a lookup.
func TestRelayRefusesBeforeLookingForTheOwner(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		length     int64
		refuse     bool
		wantStatus int
		wantCode   string
	}{
		{name: "over 8 MiB", length: tunnelBodyLimit + 1, wantStatus: http.StatusRequestEntityTooLarge, wantCode: types.ErrorCodeChannelError},
		{name: "budget spent", length: 6, refuse: true, wantStatus: http.StatusServiceUnavailable, wantCode: types.ErrorCodeTunnelBusy},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := newRelayNet()
			b := newReplica(t, n, "192.0.2.2", noBackend(t))
			b.awaitRefresh(t)
			if tc.refuse {
				b.router.mu.Lock()
				b.router.refuse = "client:" + tunnelClientIP
				b.router.mu.Unlock()
			}
			before := b.lookups.Load()

			req := tunnelRequest(sessionIDWithTag(t, replicaTag{1, 2, 3, 4}), strings.NewReader("sealed"))
			req.ContentLength = tc.length
			req.RemoteAddr = "127.0.0.1:4000"
			req.Header.Set("X-Real-IP", tunnelClientIP)
			w := httptest.NewRecorder()
			b.srv.Handler().ServeHTTP(w, req)
			if w.Code != tc.wantStatus || refusalCode(t, w) != tc.wantCode {
				t.Fatalf("tunnel = %d %q, want %d %s", w.Code, w.Body, tc.wantStatus, tc.wantCode)
			}
			if got := b.lookups.Load() - before; got != 0 {
				t.Fatalf("lookups for a refused request = %d, want 0", got)
			}
		})
	}
}

// failingReader yields some bytes, then fails as a client connection that
// broke mid-upload does.
type failingReader struct{ sent bool }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.sent {
		return 0, errors.New("connection reset by peer")
	}
	f.sent = true
	return copy(p, "sealed"), nil
}

// TestRelayClientBodyFailures: a client body that fails or outgrows 8 MiB
// is the client's fault, not relay_failed, and never reaches the owner.
func TestRelayClientBodyFailures(t *testing.T) {
	tests := []struct {
		name       string
		body       io.Reader
		wantStatus int
	}{
		{name: "client body breaks", body: &failingReader{}, wantStatus: http.StatusBadRequest},
		{name: "chunked body over 8 MiB", body: bytes.NewReader(make([]byte, tunnelBodyLimit+1)), wantStatus: http.StatusRequestEntityTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := newRelayNet()
			b := newReplica(t, n, "192.0.2.2", noBackend(t))
			ownerTag := replicaTag{9, 9, 9, 9}
			joinOwnerStub(t, n, ownerTag, func(http.ResponseWriter, *http.Request) {
				t.Error("the relay reached the owner")
			})
			b.awaitRefresh(t)

			req := tunnelRequest(sessionIDWithTag(t, ownerTag), tc.body)
			req.ContentLength = -1
			w := deadlineRecorder{httptest.NewRecorder()}
			b.srv.relayTunnel(w, req, ownerTag)
			if w.Code != tc.wantStatus || refusalCode(t, w.ResponseRecorder) != types.ErrorCodeChannelError {
				t.Fatalf("relayTunnel() refusal = %d %q, want %d %s", w.Code, w.Body, tc.wantStatus, types.ErrorCodeChannelError)
			}
		})
	}
}

// joinOwnerStub joins to n, at 192.0.2.1, an owner that answers tag queries
// with tag and relayed tunnel requests with tunnel.
func joinOwnerStub(t *testing.T, n *relayNet, tag replicaTag, tunnel http.HandlerFunc) *httptest.Server {
	t.Helper()
	owner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == relayTagPath {
			writeJSON(w, http.StatusOK, tagResponse{Tag: tag.String()})
			return
		}
		tunnel(w, r)
	}))
	t.Cleanup(owner.Close)
	n.join(netip.MustParseAddr("192.0.2.1"), owner.Listener.Addr().String())
	return owner
}

// watchedUpload is a slow client upload that records a read that returns
// after its handler has.
type watchedUpload struct {
	trickleReader
	handlerReturned atomic.Bool
	readAfterReturn atomic.Bool
}

func (u *watchedUpload) Read(p []byte) (int, error) {
	n, err := u.trickleReader.Read(p)
	if u.handlerReturned.Load() {
		u.readAfterReturn.Store(true)
	}
	return n, err
}

// TestRelayReadsTheRecordBeforeSending: an owner that answers before a slow
// upload ends leaves nothing reading the client's body once the relaying
// handler has returned, as net/http requires.
func TestRelayReadsTheRecordBeforeSending(t *testing.T) {
	const pause = 20 * time.Millisecond
	n := newRelayNet()
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	ownerTag := replicaTag{9, 9, 9, 9}
	joinOwnerStub(t, n, ownerTag, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	b.awaitRefresh(t)
	upload := &watchedUpload{trickleReader: trickleReader{payload: []byte("sealed record"), chunk: 1, pause: pause}}
	req := tunnelRequest(sessionIDWithTag(t, ownerTag), upload)
	w := deadlineRecorder{httptest.NewRecorder()}

	b.srv.relayTunnel(w, req, ownerTag)
	upload.handlerReturned.Store(true)
	time.Sleep(3 * pause)
	if upload.readAfterReturn.Load() {
		t.Fatal("the client's body was read after the relaying handler returned")
	}
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("relayTunnel() = %d, want the owner's 401", w.Code)
	}
}

// TestRelayListenerNeedsTheClientAddress: a relayed request that names no
// valid client address is refused.
func TestRelayListenerNeedsTheClientAddress(t *testing.T) {
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", noBackend(t))
	for name, realIP := range map[string]string{"missing": "", "not an address": "client"} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, a.relay.URL+relayTunnelPath, strings.NewReader("sealed"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(sessionHeader, sessionIDWithTag(t, a.srv.tag))
			if realIP != "" {
				req.Header.Set("X-Real-IP", realIP)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest || responseCode(t, resp) != types.ErrorCodeInvalidRequest {
				t.Fatalf("relayed request = %d, want 400 %s", resp.StatusCode, types.ErrorCodeInvalidRequest)
			}
		})
	}
}

// TestRelayTimeoutEndsTheExchange: an owner that does not answer within the
// relay timeout gets relay_failed, and its backend request is cancelled.
func TestRelayTimeoutEndsTheExchange(t *testing.T) {
	n := newRelayNet()
	cancelled := make(chan struct{})
	a := newReplica(t, n, "192.0.2.1", func(outer *http.Request, _ types.TunnelRequest) (routing.TunnelResponse, error) {
		<-outer.Context().Done()
		close(cancelled)
		return routing.TunnelResponse{}, outer.Context().Err()
	})
	b := newTunedReplica(t, n, "192.0.2.2", noBackend(t), func(s *Server) { s.cfg.Relay.Timeout = 200 * time.Millisecond })
	holder, session := establishSession(t, a.public.URL, testNonce(t))

	resp := postAs(context.Background(), t, b.public.URL, session, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body)
	if resp.StatusCode != http.StatusBadGateway || responseCode(t, resp) != types.ErrorCodeRelayFailed {
		t.Fatalf("relayed tunnel past the timeout = %d, want 502 %s", resp.StatusCode, types.ErrorCodeRelayFailed)
	}
	select {
	case <-cancelled:
	case <-time.After(10 * time.Second):
		t.Fatal("the owner's backend request was not cancelled")
	}
}

// TestRelayTimeoutStartsOnceTheRecordIsRead: an upload and an owner's answer
// that together outlast the relay timeout, each within it, are relayed.
func TestRelayTimeoutStartsOnceTheRecordIsRead(t *testing.T) {
	const timeout = 2 * time.Second
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", func(*http.Request, types.TunnelRequest) (routing.TunnelResponse, error) {
		time.Sleep(timeout * 3 / 5)
		return respond(http.StatusOK, "late"), nil
	})
	b := newTunedReplica(t, n, "192.0.2.2", noBackend(t), func(s *Server) { s.cfg.Relay.Timeout = timeout })
	holder, session := establishSession(t, a.public.URL, testNonce(t))
	sealed := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body
	chunk := len(sealed)/10 + 1
	upload := &trickleReader{payload: sealed, chunk: chunk, pause: timeout * 3 / 5 / time.Duration(len(sealed)/chunk+1)}
	req, err := http.NewRequest(http.MethodPost, b.public.URL+tunnelEndpoint, upload)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(sealed))
	req.Header.Set(sessionHeader, session)
	req.Header.Set("X-Real-IP", tunnelClientIP)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("relayed tunnel after a slow upload = %d, want 200", resp.StatusCode)
	}
}

// TestRelayCarriesTheClientAddressHeaders: the owner's backend sees the
// client address headers the relaying replica's front door set.
func TestRelayCarriesTheClientAddressHeaders(t *testing.T) {
	n := newRelayNet()
	seen := make(chan http.Header, 1)
	a := newReplica(t, n, "192.0.2.1", func(outer *http.Request, _ types.TunnelRequest) (routing.TunnelResponse, error) {
		seen <- outer.Header.Clone()
		return respond(http.StatusOK, ""), nil
	})
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))

	req, err := http.NewRequest(http.MethodPost, b.public.URL+tunnelEndpoint, bytes.NewReader(sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(sessionHeader, session)
	req.Header.Set("X-Real-IP", tunnelClientIP)
	req.Header.Set("X-Forwarded-For", tunnelClientIP)
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("relayed tunnel status = %d, want 200", resp.StatusCode)
	}
	got := <-seen
	for name, want := range map[string]string{"X-Real-IP": tunnelClientIP, "X-Forwarded-For": tunnelClientIP, "X-Forwarded-Proto": "https"} {
		if got.Get(name) != want {
			t.Errorf("owner's %s = %q, want %q", name, got.Get(name), want)
		}
	}
}

// TestRelayOwnerMetersTheForwardedClient: direct and relayed requests of one
// client draw on one per-client bucket at the session's owner.
func TestRelayOwnerMetersTheForwardedClient(t *testing.T) {
	n := newRelayNet()
	a := newTunedReplica(t, n, "192.0.2.1", echoBackend, func(s *Server) {
		s.clientLimiter = newLimiter(rate.Every(time.Hour), 1, 16)
	})
	b := newReplica(t, n, "192.0.2.2", noBackend(t))
	holder, session := establishSession(t, a.public.URL, testNonce(t))

	if resp := postAs(context.Background(), t, a.public.URL, session, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body); resp.StatusCode != http.StatusOK {
		t.Fatalf("direct tunnel status = %d, want 200", resp.StatusCode)
	}
	if resp := postAs(context.Background(), t, b.public.URL, session, sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}).Body); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("relayed tunnel over the owner's client rate = %d, want 429", resp.StatusCode)
	}
}

// TestRelayEnabledPublicPathIgnoresRelayHeaders: with the relay on, the public
// tunnel path still charges a request from outside the front door to its own
// address, whether its session is local or another replica's.
func TestRelayEnabledPublicPathIgnoresRelayHeaders(t *testing.T) {
	t.Parallel()
	n := newRelayNet()
	a := newReplica(t, n, "192.0.2.1", echoBackend)
	_, local := establishSession(t, a.public.URL, testNonce(t))
	for name, session := range map[string]string{"local session": local, "another replica's session": sessionIDWithTag(t, replicaTag{1, 2, 3, 4})} {
		t.Run(name, func(t *testing.T) {
			before, _ := a.router.state()
			req := tunnelRequest(session, strings.NewReader("sealed"))
			req.RemoteAddr = "192.0.2.50:4000"
			req.Header.Set("X-Real-IP", tunnelClientIP)
			a.srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
			charges, _ := a.router.state()
			if got := charges[len(before):]; len(got) != 1 || got[0] != "addr:192.0.2.50" {
				t.Fatalf("charges = %v, want one to addr:192.0.2.50", got)
			}
		})
	}
}
