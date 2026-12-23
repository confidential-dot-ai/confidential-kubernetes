package routing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/server"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const (
	// MaxTunnelRecordBytes bounds a sealed tunnel request record.
	MaxTunnelRecordBytes = 8 << 20
	// DefaultTunnelBudget is the tunnel budget when ProxyConfig sets none.
	DefaultTunnelBudget = 32 << 30
	// A tunnelled request holds up to three copies of its record (sealed,
	// opened, decoded). Its response streams: it holds the backend's head,
	// that head sealed, and the frame being sealed, each at most 64 KiB, and
	// the read buffer.
	recordCopies         = 3
	maxResponseHeadBytes = 64 << 10
	responseBufferBytes  = 256 << 10
	// clientShare is the fraction of the budget one client may hold, so one
	// client holding slow requests cannot take all of it.
	clientShare = 4
)

// TunnelReservation is what Acquire reserves for a tunnelled request with a
// record of recordBytes: every copy of the record and the buffers its streamed
// response holds.
func TunnelReservation(recordBytes int64) int64 {
	return recordCopies*recordBytes + responseBufferBytes
}

// backendDigestMismatch is the body of the 502 a workload route gets when the
// backend was stamped under another allowlist than the router (B8).
const backendDigestMismatch = "backend_digest_mismatch"

// ExporterHeader carries the tunnel's channel-binding exporter to backends.
// Only the tunnel may set it: the routing listener drops a client's value.
const ExporterHeader = "X-C8s-Exporter"

// ConnectionHeader names the public connection nginx relayed a request on,
// replacing any client value. It pairs a routing-listener request with the
// attest-lb handshake on the same connection; it is not evidence.
const ConnectionHeader = "X-C8s-Connection"

// ExpectAllowlistHeader carries, in hex, the allowlist digest a client read
// from the router stamp it verified. The routing listener refuses a request
// whose value is not its own router digest, so a client forwarding on a
// cached verdict learns that the router renewed under another allowlist.
const ExpectAllowlistHeader = "X-C8s-Expect-Allowlist"

// ExpectRouteHeader carries, in hex, the route digest a client verified. The
// routing listener refuses a request whose value is not the applied route
// digest, so a client forwarding on a cached verdict learns that the route
// manifest changed.
const ExpectRouteHeader = "X-C8s-Expect-Route"

// Binding is what a client verified on an attested handshake: the digest of
// the manifest it bound, and the allowlist digest of the router stamp on the
// mesh leaf it bound, empty for a leaf without one.
type Binding struct {
	RouteDigest  [sha256.Size]byte
	RouterDigest string
}

// HeldBinding is a connection's binding, held by one request until Release.
type HeldBinding struct {
	Binding
	// RefusedWith is the code an earlier request on the connection was
	// refused with, "" for none.
	RefusedWith string
	// Refuse refuses the connection's later requests with code, unless a
	// handshake rebinds it first.
	Refuse  func(code string)
	Release func()
}

// ConnectionBindings holds the attest-lb binding of each public connection.
type ConnectionBindings interface {
	// Hold returns connection's binding, or nil for none. A held binding
	// does not lapse.
	Hold(connection string) *HeldBinding
}

// BindingChangedError refuses a request held to another route or router
// digest than the router's. Code is the error code for it. From Forward, a
// route_digest_changed carries the applied RouteDigest, and a
// router_digest_changed the router's mesh leaf and mesh CA in TACertPEM, as an
// attestation bundle carries them.
type BindingChangedError struct {
	Code        string
	RouteDigest []byte
	TACertPEM   string
}

func (e *BindingChangedError) Error() string {
	return "routing: session binding changed: " + e.Code
}

// BackendError records a failed backend exchange without carrying request data.
type BackendError struct {
	Backend string
	Stage   string
	Err     error
}

func (e *BackendError) Error() string {
	return fmt.Sprintf("backend %s: %v", e.Backend, e.Err)
}

func (e *BackendError) Unwrap() error { return e.Err }

// ErrorClass maps a routing or transport error to a fixed canonical class so
// logs never echo client-supplied text from raw error strings.
func ErrorClass(err error) string {
	if cls := server.ErrorClass(err); cls != "unknown" {
		return cls
	}
	switch {
	case errors.Is(err, errBackendDigestMismatch),
		errors.Is(err, errRouterStampDamaged),
		errors.Is(err, errRouterRenewed),
		errors.Is(err, errRouterCredential),
		errors.Is(err, errBackendHandshake):
		return "tls"
	case errors.Is(err, overenc.ErrHeadTooLarge):
		return "response_too_large"
	case errors.Is(err, overenc.ErrMalformedEnvelope):
		return "protocol"
	default:
		return "unknown"
	}
}

// ProxyConfig configures a Proxy.
type ProxyConfig struct {
	State      *State
	Transports *Transports
	// Bindings refuses a routing-listener request on a connection whose
	// binding no longer holds. Required.
	Bindings ConnectionBindings
	// Timeout bounds a request on the routing listener while no data moves
	// either way, and a tunnelled request's whole backend exchange, until
	// the caller closes the streamed body. Zero means none.
	Timeout time.Duration
	// TunnelBudget bounds the bytes tunnelled requests in flight may buffer
	// (Acquire); one client may hold a quarter of it, or at least one
	// full-size request. Zero means DefaultTunnelBudget.
	TunnelBudget int64
	// Agents resolves the agent a pattern route names to the address
	// discovery reports for it. nil resolves none: a pattern route then
	// answers 404.
	Agents *AgentIndex
	Logger *slog.Logger
}

// Proxy routes application requests by the applied manifest. It serves the
// routing listener as an http.Handler and the automated ingress tunnel through
// Forward, so both resolve against the same State (A7).
type Proxy struct {
	state      *State
	transports *Transports
	bindings   ConnectionBindings
	agents     *AgentIndex
	timeout    time.Duration
	// connWait bounds a request's wait for a backend connection.
	connWait time.Duration
	log      *slog.Logger

	budgetMu  sync.Mutex
	budget    int64            // bytes tunnelled requests may reserve
	perClient int64            // of those, what one client may hold
	reserved  int64            // bytes reserved by tunnelled requests in flight
	held      map[string]int64 // client -> bytes its requests reserve
}

// NewProxy returns a Proxy.
func NewProxy(cfg ProxyConfig) *Proxy {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	budget := cfg.TunnelBudget
	if budget <= 0 {
		budget = DefaultTunnelBudget
	}
	return &Proxy{
		state:      cfg.State,
		transports: cfg.Transports,
		bindings:   cfg.Bindings,
		agents:     cfg.Agents,
		timeout:    cfg.Timeout,
		connWait:   connWait,
		log:        logger,
		budget:     budget,
		perClient:  min(max(budget/clientShare, TunnelReservation(MaxTunnelRecordBytes)), budget),
		held:       make(map[string]int64),
	}
}

// Session and Current read the State the proxy routes by, so a handshake
// binds the digest of the manifest its tunnel then routes by (A5, E2).
func (p *Proxy) Session() (*Applied, error) { return p.state.Session() }

// Current returns the applied manifest, or nil before the first apply.
func (p *Proxy) Current() *Applied { return p.state.Current() }

// SyncRouterDigest returns the router digest bound requests are checked
// against, first rereading the router's credential when it differs from leaf,
// the digest of the leaf a handshake is about to present.
func (p *Proxy) SyncRouterDigest(leaf string) (string, error) {
	if p.transports == nil {
		return "", nil
	}
	if current, known := p.transports.knownRouterDigest(); known && current == leaf {
		return current, nil
	}
	if err := p.transports.syncRouterDigest(); err != nil {
		return "", err
	}
	return p.transports.RouterDigest(), nil
}

// Acquire reserves TunnelReservation(recordBytes) for a tunnelled request
// from client. It reports false when the budget, or client's share of it,
// cannot cover that. The caller holds the reservation from reading the record
// until the sealed response ends, then calls release once.
func (p *Proxy) Acquire(client string, recordBytes int64) (release func(), ok bool) {
	n := TunnelReservation(recordBytes)
	p.budgetMu.Lock()
	defer p.budgetMu.Unlock()
	if p.reserved+n > p.budget || p.held[client]+n > p.perClient {
		return nil, false
	}
	p.reserved += n
	p.held[client] += n
	return func() {
		p.budgetMu.Lock()
		defer p.budgetMu.Unlock()
		p.reserved -= n
		if p.held[client] -= n; p.held[client] == 0 {
			delete(p.held, client)
		}
	}, true
}

// ServeHTTP routes r by its Host (M1) and the path bytes it arrived with
// (routes.Table.Select). It drops a client's X-C8s-Exporter: backends trust
// it as the tunnel's channel binding. A request on a bound connection is
// routed only while its binding holds, one carrying X-C8s-Expect-Route only
// while that digest is the applied one, and one carrying
// X-C8s-Expect-Allowlist only while that digest is the router's.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	expect := takeExpectations(r)
	applied := p.state.Current()
	if applied == nil {
		http.Error(w, "routes not applied", http.StatusServiceUnavailable) // A2
		return
	}
	if expect.routeChanged(applied) {
		http.Error(w, types.ErrorCodeRouteDigestChanged, http.StatusServiceUnavailable)
		return
	}
	expectedDigest, err := p.checkExpected(expect.allowlist)
	if err != nil {
		// No binding holds the request yet, so this refuses it alone.
		p.refuseFailedCheck(w, r, unboundRequest{proxy: p}, err)
		return
	}
	var hold heldTo = unboundRequest{proxy: p, expectedDigest: expectedDigest}
	binding := p.bindings.Hold(expect.connection)
	if binding != nil {
		defer binding.Release()
		bound := boundConnection{proxy: p, binding: binding}
		if err := bound.admit(expectedDigest, applied); err != nil {
			p.refuseFailedCheck(w, r, bound, err)
			return
		}
		hold = bound
	}
	route, target, ok := p.selectRoute(applied, r)
	if !ok {
		http.NotFound(w, r) // M5
		return
	}
	transport, ok := hold.transport(route)
	if !ok {
		hold.refuse(w, r, types.ErrorCodeRouterDigestChanged)
		return
	}
	if p.timeout > 0 {
		var stop func()
		w, r, stop = idleExchange(w, r, p.timeout)
		defer stop()
	}
	r, stopWait := p.awaitConn(r)
	defer stopWait()
	p.reverseProxy(transport, route, target, func(err error) {
		if binding != nil && errors.Is(err, errRouterRenewed) {
			hold.refuse(w, r, types.ErrorCodeRouterDigestChanged)
			return
		}
		p.backendFailure(r.Context(), err, route.Backend.Address).write(w)
	}).ServeHTTP(w, r)
}

// clientExpectations are the routing headers a request arrives with: the
// public connection nginx relayed it on, and the digests the client read from
// the router stamp it verified.
type clientExpectations struct {
	connection string
	allowlist  []string
	route      []string
}

// takeExpectations reads the routing headers and drops them, so a backend
// never sees a client's value of any of them.
func takeExpectations(r *http.Request) clientExpectations {
	r.Header.Del(ExporterHeader)
	expect := clientExpectations{
		connection: r.Header.Get(ConnectionHeader),
		allowlist:  r.Header.Values(ExpectAllowlistHeader),
		route:      r.Header.Values(ExpectRouteHeader),
	}
	r.Header.Del(ConnectionHeader)
	r.Header.Del(ExpectAllowlistHeader)
	r.Header.Del(ExpectRouteHeader)
	return expect
}

// routeChanged reports whether the client verified another route manifest
// than the applied one. A malformed value is no manifest.
func (e clientExpectations) routeChanged(applied *Applied) bool {
	if len(e.route) == 0 {
		return false
	}
	route := applied.Signed.Digest()
	return !bytes.Equal(decodeExpected(e.route), route[:])
}

// selectRoute is Table.Select, with the agent a pattern route names resolved
// to the address discovery reports for it. An agent discovery does not know
// gets no route.
func (p *Proxy) selectRoute(applied *Applied, r *http.Request) (routes.Route, *url.URL, bool) {
	route, target, ok := applied.Table.Select(r)
	if !ok || route.Backend.AgentLabel == "" {
		return route, target, ok
	}
	addr, ok := p.agents.Lookup(route.Backend.AgentLabel, route.Backend.AgentPort)
	if !ok {
		return routes.Route{}, nil, false
	}
	route.Backend.Address = addr
	return route, target, true
}

// heldTo is what a routing-listener request is held to while it is routed:
// the credential binding of the connection it arrived on, or, on a connection
// no binding holds, the router digest the client claimed to have verified. It
// decides which backend pool the request may take and how a refusal reaches
// it.
type heldTo interface {
	// transport returns route's backend transport, none from a workload
	// pool built under another router digest.
	transport(route routes.Route) (*http.Transport, bool)
	refuse(w http.ResponseWriter, r *http.Request, code string)
}

// boundConnection is a request on a connection an attest-lb handshake bound.
type boundConnection struct {
	proxy   *Proxy
	binding *HeldBinding
}

// admit reports why the request may no longer be routed, nil to route it: the
// connection is refused already, the digests it was bound to changed, or the
// client claims to have verified another router digest than it bound.
func (c boundConnection) admit(expectedDigest string, applied *Applied) error {
	if c.binding.RefusedWith != "" {
		return &BindingChangedError{Code: c.binding.RefusedWith}
	}
	if err := c.proxy.checkBinding(c.binding.Binding, applied); err != nil {
		return err
	}
	if expectedDigest != "" && c.binding.RouterDigest != expectedDigest {
		return &BindingChangedError{Code: types.ErrorCodeRouterDigestChanged}
	}
	return nil
}

func (c boundConnection) transport(route routes.Route) (*http.Transport, bool) {
	return c.proxy.transports.ForRouterDigest(route.Backend, c.binding.RouterDigest)
}

// The refusal holds for the connection's later requests too, even if the
// digests change back.
func (c boundConnection) refuse(w http.ResponseWriter, _ *http.Request, code string) {
	c.binding.Refuse(code)
	c.proxy.log.Debug("bound request refused", "status", http.StatusServiceUnavailable, "code", code)
	http.Error(w, code, http.StatusServiceUnavailable)
}

// unboundRequest is a request on a connection no binding holds. It takes the
// pool pinned to the router digest it claimed, which checkExpected admitted,
// and the unpinned pool when it claimed none.
type unboundRequest struct {
	proxy          *Proxy
	expectedDigest string
}

func (u unboundRequest) transport(route routes.Route) (*http.Transport, bool) {
	if u.expectedDigest == "" {
		return u.proxy.transports.For(route.Backend), true
	}
	return u.proxy.transports.ForRouterDigest(route.Backend, u.expectedDigest)
}

func (unboundRequest) refuse(w http.ResponseWriter, _ *http.Request, code string) {
	http.Error(w, code, http.StatusServiceUnavailable)
}

// refuseFailedCheck answers a failed credential check: a changed binding is
// refused through hold, an unreadable credential is a backend failure the
// client may retry.
func (p *Proxy) refuseFailedCheck(w http.ResponseWriter, r *http.Request, hold heldTo, err error) {
	var changed *BindingChangedError
	if errors.As(err, &changed) {
		hold.refuse(w, r, changed.Code)
		return
	}
	p.log.Warn("router credential unavailable", "status", http.StatusBadGateway, "error_class", ErrorClass(err))
	http.Error(w, "backend unavailable", http.StatusBadGateway)
}

// checkBinding refreshes the published credential before admitting a bound request.
func (p *Proxy) checkBinding(
	b Binding,
	applied *Applied,
) error {
	if applied.Signed.Digest() != b.RouteDigest {
		return &BindingChangedError{Code: types.ErrorCodeRouteDigestChanged}
	}
	routerDigest := ""
	if p.transports != nil {
		if err := p.transports.syncRouterDigest(); err != nil {
			return err
		}
		routerDigest = p.transports.RouterDigest()
	}
	if routerDigest != b.RouterDigest {
		return &BindingChangedError{Code: types.ErrorCodeRouterDigestChanged}
	}
	return nil
}

// checkExpected refreshes the published credential, as checkBinding does, and
// returns the expected digest only when it matches the router's, "" when the
// client expects none. A malformed value or an unstamped router matches
// nothing.
func (p *Proxy) checkExpected(expected []string) (string, error) {
	if len(expected) == 0 {
		return "", nil
	}
	changed := &BindingChangedError{Code: types.ErrorCodeRouterDigestChanged}
	want := decodeExpected(expected)
	if want == nil {
		return "", changed
	}
	if p.transports != nil {
		if err := p.transports.syncRouterDigest(); err != nil {
			return "", err
		}
	}
	if p.transports.RouterDigest() != string(want) {
		return "", changed
	}
	return string(want), nil
}

// decodeExpected returns the one SHA-256 digest an expect header carries in
// hex, or nil for anything else.
func decodeExpected(values []string) []byte {
	want, err := hex.DecodeString(values[0])
	if len(values) != 1 || err != nil || len(want) != sha256.Size {
		return nil
	}
	return want
}

// backendFailure logs a failed backend exchange and returns the response it
// gets. A digest mismatch is expected for a while after every allowlist
// write, so it logs at Info; a damaged router stamp is logged at Error once
// per leaf where it is parsed, so here it blames no backend. A backend the
// request never reached (backendUnreached) gets a 503 the client may retry.
// Any other failure is logged with its stage in the message: a log pipeline
// that keeps only the message of a line still tells a refused connection from
// a failed handshake and from an exchange that broke on a connection.
func (p *Proxy) backendFailure(ctx context.Context, err error, backend string) failureResponse {
	stage := failureStage(ctx, err)
	switch {
	case errors.Is(err, errRouterRenewed):
		p.log.Debug(types.ErrorCodeRouterDigestChanged, "status", http.StatusServiceUnavailable, "backend", backend, "stage", stage, "error_class", ErrorClass(err))
		return failureResponse{status: http.StatusServiceUnavailable, text: types.ErrorCodeRouterDigestChanged}
	case errors.Is(err, errBackendDigestMismatch):
		p.log.Info("backend request refused", "status", http.StatusBadGateway, "backend", backend, "stage", stage, "error_class", ErrorClass(err))
		return failureResponse{status: http.StatusBadGateway, text: backendDigestMismatch}
	case errors.Is(err, errRouterStampDamaged):
		p.log.Debug("router stamp damaged", "status", http.StatusBadGateway, "backend", backend, "stage", stage, "error_class", ErrorClass(err))
	case backendUnreached(stage, err):
		p.log.Warn("backend request failed: "+stage, "status", http.StatusServiceUnavailable, "backend", backend, "stage", stage, "error_class", ErrorClass(err))
		return failureResponse{status: http.StatusServiceUnavailable, retry: true}
	default:
		p.log.Warn("backend request failed: "+stage, "status", http.StatusBadGateway, "backend", backend, "stage", stage, "error_class", ErrorClass(err))
	}
	return failureResponse{status: http.StatusBadGateway, text: "backend unavailable"}
}

// failureResponse is the router's answer to a request its backend did not
// answer: text as a plain-text body, or with retry a JSON error and
// Retry-After.
type failureResponse struct {
	status int
	text   string
	retry  bool
}

// retryAfterSeconds is the Retry-After of a backend the request did not reach.
const retryAfterSeconds = "1"

var unreachedBody, _ = json.Marshal(types.ErrorResponse{
	Error:   types.ErrorCodeBackendUnavailable,
	Message: "the backend did not take the request; retry shortly",
})

func (f failureResponse) write(w http.ResponseWriter) {
	if !f.retry {
		http.Error(w, f.text, f.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", retryAfterSeconds)
	w.WriteHeader(f.status)
	_, _ = w.Write(unreachedBody)
}

func (f failureResponse) tunnel() TunnelResponse {
	if !f.retry {
		return textResponse(f.status, f.text)
	}
	return TunnelResponse{
		Head: types.TunnelResponseHead{
			Status: f.status,
			Headers: []types.HeaderField{
				{Name: "Content-Type", Value: "application/json"},
				{Name: "Retry-After", Value: retryAfterSeconds},
			},
		},
		Body: io.NopCloser(bytes.NewReader(unreachedBody)),
	}
}

// backendUnreached reports whether a request failed at stage before any of it
// reached the backend for want of a connection: none could be dialled, none
// was free within the wait, or the handshake broke off on the network. A
// handshake either side refused on verification is not one.
func backendUnreached(stage string, err error) bool {
	switch stage {
	case "dial", "busy":
		return true
	case "handshake":
		var netErr net.Error
		return errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, context.Canceled) ||
			errors.Is(err, io.EOF) ||
			errors.Is(err, io.ErrUnexpectedEOF) ||
			errors.Is(err, syscall.ECONNRESET) ||
			(errors.As(err, &netErr) && netErr.Timeout())
	}
	return false
}

// connWait bounds how long a request waits for a backend connection: a pooled
// one freeing up, or a new one through its dial and handshake.
const connWait = dialTimeout + handshakeTimeout

// errBackendBusy cancels a request that got no backend connection within
// connWait.
var errBackendBusy = errors.New("no backend connection within the wait")

// awaitConn gives r p.connWait to get a backend connection, then cancels it
// with errBackendBusy. Once it has one, the wait no longer applies. stop
// releases the timer.
func (p *Proxy) awaitConn(r *http.Request) (_ *http.Request, stop func()) {
	ctx, cancel := context.WithCancelCause(r.Context())
	var mu sync.Mutex
	got := false
	timer := time.AfterFunc(p.connWait, func() {
		mu.Lock()
		defer mu.Unlock()
		if !got {
			cancel(errBackendBusy)
		}
	})
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			mu.Lock()
			defer mu.Unlock()
			got = true
			timer.Stop()
		},
	})
	return r.WithContext(ctx), func() { timer.Stop() }
}

// failureStage names where a backend exchange failed: "cancelled" when the
// client went away, "credential" when the router could not read its own
// credential for the dial, "dial" before a connection existed, "handshake" on
// a new connection, "busy" when no connection came within the wait, and
// "exchange" once the request was on a connection, new or pooled. Both kinds
// of backend mark the first stages where they dial.
// ctx is the request's: the idle timeout cancels it too, and net/http then
// reports context.Canceled as it does for a client that left, so only the
// cause tells a backend that stalled from a client that went away. net/http
// can return that cancellation before a dial in progress returns its own
// error, so a stall with no marked stage is "idle": no data moved within the
// timeout, in a step this does not know.
func failureStage(ctx context.Context, err error) string {
	cause := context.Cause(ctx)
	idle := errors.Is(cause, errIdle)
	busy := errors.Is(cause, errBackendBusy)
	switch {
	case errors.Is(err, context.Canceled) && !idle && !busy:
		return "cancelled"
	case errors.Is(err, errRouterCredential):
		return "credential"
	case errors.Is(err, errBackendHandshake):
		return "handshake"
	case errors.Is(err, errBackendDial):
		return "dial"
	case idle:
		return "idle"
	case busy:
		return "busy"
	}
	return "exchange"
}

// clientAddressHeaders name the client's network address. A tunnelled request
// takes them from the outer request nginx populated, never from the sealed
// headers the client chose (router R2). Either way they are metadata the host
// can forge, not identity.
var clientAddressHeaders = []string{"X-Real-IP", "X-Forwarded-For", "X-Forwarded-Proto"}

// sealedDropped are sealed headers never forwarded: hop-by-hop fields
// (RFC 9110 §7.6.1), whose Connection list would let a client strip headers
// the tunnel sets, and the client-address fields.
var sealedDropped = map[string]bool{
	"host": true, "content-length": true, "x-c8s-session": true, "x-c8s-connection": true,
	"connection": true, "proxy-connection": true, "keep-alive": true, "te": true,
	"trailer": true, "transfer-encoding": true, "proxy-authenticate": true, "proxy-authorization": true,
	"x-real-ip": true, "x-forwarded-for": true, "x-forwarded-proto": true, "forwarded": true,
}

// forwardsSealed reports whether the tunnel forwards a sealed header named
// name. As nginx does, it drops every name with an underscore: a backend
// that folds '_' into '-' would read X-C8s_Exporter as the exporter, or
// X_Real_IP as the client address.
func forwardsSealed(name string) bool {
	name = strings.ToLower(name)
	return !sealedDropped[name] && !strings.Contains(name, "_")
}

// TunnelResponse is the response to a tunnelled request: its head, and its
// body as the backend streams it.
type TunnelResponse struct {
	Head types.TunnelResponseHead
	// Body is http.NoBody when the backend declared an empty body. It fails
	// with the backend's error if the exchange breaks after the head. The
	// caller closes it.
	Body io.ReadCloser
}

// Forward routes a request reconstructed from the automated ingress tunnel
// (A7), within outer's context. The request holds to the route and router
// digests it lists, or else to those of bound, its session's. Its host is the
// sealed Host header, never outer's host: a sealed request without exactly
// one gets 400 (M1). Routing outcomes the client must see (A2, M5) are
// responses. A *BindingChangedError means a digest the request holds to no
// longer applies and nothing was forwarded; any other error means the backend
// failed before its response head (B5). The caller holds a reservation from
// Acquire.
func (p *Proxy) Forward(outer *http.Request, req types.TunnelRequest, bound Binding) (TunnelResponse, error) {
	ctx, cancel := outer.Context(), context.CancelFunc(func() {})
	if p.timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, p.timeout)
	}
	resp, err := p.forward(ctx, outer, req, bound)
	if err != nil || resp.Body == http.NoBody {
		cancel()
		return resp, err
	}
	resp.Body = cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

func (p *Proxy) forward(ctx context.Context, outer *http.Request, req types.TunnelRequest, bound Binding) (TunnelResponse, error) {
	// RFC 9110 §5.6.2 tokens for method and header names; forwardsSealed drops
	// header names with underscores.
	if !httpguts.ValidHeaderFieldName(req.Method) {
		return textResponse(http.StatusBadRequest, "invalid request method"), nil
	}
	var host string
	var hosts int
	for _, f := range req.Headers {
		if !httpguts.ValidHeaderFieldName(f.Name) {
			return textResponse(http.StatusBadRequest, "invalid header name"), nil
		}
		if !httpguts.ValidHeaderFieldValue(f.Value) {
			return textResponse(http.StatusBadRequest, "invalid header value"), nil
		}
		switch {
		case strings.EqualFold(f.Name, "Host"):
			host = f.Value
			hosts++
		case strings.EqualFold(f.Name, "Upgrade"):
			// The tunnel carries one response per request; it cannot carry
			// an upgraded connection.
			return textResponse(http.StatusBadRequest, "the tunnel does not carry protocol upgrades"), nil
		}
	}
	if hosts != 1 {
		return textResponse(http.StatusBadRequest, "the sealed request must carry exactly one Host header"), nil
	}
	if !validSealedHost(host) {
		return textResponse(http.StatusBadRequest, "invalid Host header"), nil
	}
	applied := p.state.Current()
	if applied == nil {
		return textResponse(http.StatusServiceUnavailable, "routes not applied"), nil
	}
	// Checked against the manifest that then routes the request.
	if err := checkTunnelRoute(req, bound, applied); err != nil {
		return TunnelResponse{}, err
	}
	routerDigest, err := p.tunnelRouterDigest(req, bound)
	if err != nil {
		return TunnelResponse{}, err
	}

	header := http.Header{}
	for _, f := range req.Headers {
		if forwardsSealed(f.Name) {
			header.Add(f.Name, f.Value)
		}
	}
	for _, name := range clientAddressHeaders {
		if v, ok := outer.Header[http.CanonicalHeaderKey(name)]; ok {
			header[http.CanonicalHeaderKey(name)] = v
		}
	}
	in := (&http.Request{
		Method:        req.Method,
		URL:           &url.URL{Path: "/"},
		RequestURI:    req.Path,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Host:          host,
		Body:          io.NopCloser(bytes.NewReader(req.Body)),
		GetBody:       func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(req.Body)), nil },
		ContentLength: int64(len(req.Body)),
	}).WithContext(ctx)
	// in carries the sealed Host and request target only, so the outer
	// request's host never reaches Select (M1).
	route, target, ok := p.selectRoute(applied, in)
	if !ok {
		return textResponse(http.StatusNotFound, "404 page not found"), nil
	}

	for attempt := 1; ; attempt++ {
		resp, err := p.forwardUnder(in, route, target, routerDigest)
		if !errors.Is(err, errRouterRenewed) || attempt == renewalAttempts {
			return resp, err
		}
		// The leaf renewed after routerDigest was read and before the dial,
		// so nothing reached the backend: route again if req holds to the
		// digest now published.
		if routerDigest, err = p.tunnelRouterDigest(req, bound); err != nil {
			return TunnelResponse{}, err
		}
		in.Body = io.NopCloser(bytes.NewReader(req.Body))
	}
}

// renewalAttempts bounds how often Forward routes one request again after the
// router leaf renews under it.
const renewalAttempts = 3

// forwardUnder sends in over a connection established under routerDigest. It
// returns errRouterRenewed, having sent nothing, if the published leaf no
// longer carries routerDigest.
func (p *Proxy) forwardUnder(in *http.Request, route routes.Route, target *url.URL, routerDigest string) (TunnelResponse, error) {
	transport, ok := p.transports.ForRouterDigest(route.Backend, routerDigest)
	if !ok {
		return TunnelResponse{}, errRouterRenewed
	}
	in, stopWait := p.awaitConn(in)
	defer stopWait()
	var backendErr error
	rp := p.reverseProxy(transport, route, target, func(err error) { backendErr = err })
	// Take the body before the copy ReverseProxy does after this hook, so the
	// caller streams it and a failed read reaches the caller as an error.
	var body io.ReadCloser
	rp.ModifyResponse = func(res *http.Response) error {
		if res.StatusCode == http.StatusSwitchingProtocols {
			return errors.New("backend switched protocols on a tunnelled request")
		}
		body, res.Body = res.Body, http.NoBody
		// Trailers arrive after the body the caller streams; the tunnel
		// drops them, so the head must not announce them.
		res.Trailer = nil
		return nil
	}
	rec := &capture{header: http.Header{}}
	rp.ServeHTTP(rec, in)
	if errors.Is(backendErr, errRouterRenewed) {
		return TunnelResponse{}, errRouterRenewed
	}
	if errors.Is(backendErr, errBackendDigestMismatch) || errors.Is(backendErr, errRouterStampDamaged) ||
		backendErr != nil && backendUnreached(failureStage(in.Context(), backendErr), backendErr) {
		return p.backendFailure(in.Context(), backendErr, route.Backend.Address).tunnel(), nil
	}
	if backendErr != nil {
		return TunnelResponse{}, &BackendError{
			Backend: route.Backend.Address,
			Stage:   failureStage(in.Context(), backendErr),
			Err:     backendErr,
		}
	}
	return TunnelResponse{
		Head: types.TunnelResponseHead{Status: rec.status, Headers: headerFields(rec.header)},
		Body: body,
	}, nil
}

// checkTunnelRoute refuses req unless the applied route digest is one it holds
// to. It reads no credential.
func checkTunnelRoute(req types.TunnelRequest, bound Binding, applied *Applied) error {
	digest := applied.Signed.Digest()
	if !holdsTo(req.ExpectRoute, bound.RouteDigest[:], digest[:]) {
		return &BindingChangedError{Code: types.ErrorCodeRouteDigestChanged, RouteDigest: digest[:]}
	}
	return nil
}

// tunnelRouterDigest refreshes the router credential, retiring the pools of a
// digest it replaces, and returns its router digest if req holds to it.
func (p *Proxy) tunnelRouterDigest(req types.TunnelRequest, bound Binding) (string, error) {
	cred, current, err := p.transports.syncCredential()
	if err != nil {
		return "", err
	}
	if !holdsToRouter(req, bound, current) {
		return "", routerChangedError(cred)
	}
	return current, nil
}

// holdsToRouter reports whether req may be routed under the router digest
// current. A damaged stamp matches no digest a request names.
func holdsToRouter(req types.TunnelRequest, bound Binding, current string) bool {
	if current == damagedRouterStamp && len(req.ExpectRouter) > 0 {
		return false
	}
	return holdsTo(req.ExpectRouter, []byte(bound.RouterDigest), []byte(current))
}

func routerChangedError(cred MeshCredential) error {
	bundle, err := cred.bundlePEM()
	if err != nil {
		return err
	}
	return &BindingChangedError{Code: types.ErrorCodeRouterDigestChanged, TACertPEM: bundle}
}

// holdsTo reports whether current is one of expected, or bound when expected
// is empty.
func holdsTo(expected [][]byte, bound, current []byte) bool {
	if len(expected) == 0 {
		return bytes.Equal(bound, current)
	}
	return slices.ContainsFunc(expected, func(d []byte) bool { return bytes.Equal(d, current) })
}

// cancelOnClose ends the backend exchange's context once its body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// reverseProxy forwards to route's backend at target, which Select built
// (B6). onErr runs when the backend cannot be reached or fails verification;
// nothing is retried, in plaintext or on another route (B5). The transport
// resends a request to the same backend only when it wrote none of it.
func (p *Proxy) reverseProxy(transport *http.Transport, route routes.Route, target *url.URL, onErr func(error)) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: transport,
		ErrorLog:  server.NewErrorLog(p.log),
		Rewrite: func(pr *httputil.ProxyRequest) {
			holdSmallBody(pr.Out)
			out := *target
			out.Scheme = "https"
			out.Host = route.Backend.Address
			pr.Out.URL = &out
			pr.Out.Host = pr.In.Host
			// ReverseProxy drops these before Rewrite; nginx set them for
			// the backend (router R2).
			for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Proto"} {
				if v, ok := pr.In.Header[name]; ok {
					pr.Out.Header[name] = v
				}
			}
		},
		FlushInterval: -1,
		ErrorHandler: func(_ http.ResponseWriter, _ *http.Request, err error) {
			onErr(err)
		},
	}
}

// rewindBodyBytes is the largest request body the router holds so that the
// transport can resend it.
const rewindBodyBytes = 64 << 10

// holdSmallBody reads a body of at most rewindBodyBytes into memory. An HTTP/1
// backend that answers before reading the whole body (a refusal by its
// headers) closes the connection after the response without announcing it,
// and the next request on that pooled connection fails. net/http writes a
// streamed body after flushing the headers, but an in-memory one with them,
// so the backend has the whole request when it answers. The held body is also
// rewindable: net/http resends a request on a fresh connection when the pooled
// one failed before any byte was written. A larger body, or one that fails to
// read, is left to stream.
func holdSmallBody(out *http.Request) {
	if out.Body == nil || out.GetBody != nil || out.ContentLength <= 0 || out.ContentLength > rewindBodyBytes {
		return
	}
	body, err := io.ReadAll(out.Body)
	if err != nil {
		out.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), errorReader{err}))
		return
	}
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
}

// errorReader fails every read with err.
type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

func textResponse(status int, msg string) TunnelResponse {
	return TunnelResponse{
		Head: types.TunnelResponseHead{
			Status:  status,
			Headers: []types.HeaderField{{Name: "Content-Type", Value: "text/plain; charset=utf-8"}},
		},
		Body: io.NopCloser(strings.NewReader(msg)),
	}
}

// headerFields flattens h into ordered pairs: names sorted, values of one name
// in backend order. ReverseProxy already dropped the hop-by-hop fields.
func headerFields(h http.Header) []types.HeaderField {
	names := make([]string, 0, len(h))
	for name := range h {
		if strings.EqualFold(name, "Content-Length") {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var fields []types.HeaderField
	for _, name := range names {
		for _, v := range h[name] {
			fields = append(fields, types.HeaderField{Name: name, Value: v})
		}
	}
	return fields
}

// capture records the status and headers of a tunnelled response; Forward
// takes the body in ModifyResponse.
type capture struct {
	header http.Header
	status int
}

func (c *capture) Header() http.Header { return c.header }

func (c *capture) WriteHeader(status int) {
	if c.status == 0 && status >= 200 {
		c.status = status
	}
}

func (c *capture) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return len(b), nil
}

// validSealedHost reports whether host is a syntactically valid Host header
// whose optional port is numeric.
func validSealedHost(host string) bool {
	if host == "" || !httpguts.ValidHostHeader(host) {
		return false
	}
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end <= 1 {
			return false
		}
		addr, err := netip.ParseAddr(host[1:end])
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return false
		}
		rest := host[end+1:]
		if rest == "" {
			return true
		}
		if rest[0] != ':' {
			return false
		}
		return validPort(rest[1:])
	}
	if strings.ContainsAny(host, "[]") {
		return false
	}
	colon := strings.IndexByte(host, ':')
	if colon < 0 {
		return true
	}
	if colon == 0 || strings.ContainsRune(host[colon+1:], ':') {
		return false
	}
	return validPort(host[colon+1:])
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	n := 0
	for i := range len(port) {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}
