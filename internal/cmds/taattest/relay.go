package taattest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/server"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// The relay listener's routes.
const (
	relayTagPath    = "/relay/tag"
	relayTunnelPath = "/relay/tunnel"
)

// RelayConfig lets a replica pass a tunnel request for a session it does not
// hold to the replica that does.
type RelayConfig struct {
	// Peers is HOST:PORT, a name that resolves to every replica and the port
	// their relay listeners answer on.
	Peers string
	// Dial reaches a peer's relay listener.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// ChallengePort is the loopback port of this pod's acme sidecar. Set, the
	// replicas answer the HTTP-01 challenges of each other's sidecars, which
	// DialMember reaches: a roll to another release has peers under another
	// workload name, and its new pod gets no other certificate.
	ChallengePort int
	DialMember    func(ctx context.Context, network, addr string) (net.Conn, error)
	// Lookup resolves Peers' host. nil uses the default resolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// Timeout bounds one exchange with the owner from when the client's
	// record has been read, as the owner's --backend-timeout counts from
	// then; writing to the client keeps the tunnel I/O deadline, as a local
	// response does. Defaults to defaultRelayTimeout.
	Timeout time.Duration
}

// defaultRelayTimeout exceeds the default --backend-timeout.
const defaultRelayTimeout = time.Hour + time.Minute

// errPeerUnreachable marks a relay that sent nothing: the owner could not be
// dialled or its mesh handshake failed.
var errPeerUnreachable = errors.New("relay peer unreachable")

// newReplicaTag picks the tag this replica's session IDs start with.
func newReplicaTag() replicaTag {
	var tag replicaTag
	_, _ = rand.Read(tag[:]) // crypto/rand.Read never returns an error
	return tag
}

// relayClient carries relayed requests and tag queries to peers, one
// connection each, so no connection outlives the leaf it authenticated.
func relayClient(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dial(ctx, network, addr)
				if err != nil {
					return nil, fmt.Errorf("%w: %w", errPeerUnreachable, err)
				}
				return conn, nil
			},
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// RelayHandler serves the relay listener: the replica's tag, its acme sidecar's
// challenges, and tunnel requests other replicas relay to this one.
func (s *Server) RelayHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+relayTagPath, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, tagResponse{Tag: s.tag.String()})
	})
	mux.Handle("POST "+relayTunnelPath, issuer.RateLimitBy(s.clientLimiter, relayedClientKey, http.HandlerFunc(s.handleRelayedTunnel)))
	if s.challenges != nil {
		mux.HandleFunc("GET "+relayChallengePath+"{token}", s.handleRelayedChallenge)
	}
	return server.RequestLogger(mux)
}

// ServeRelay runs the relay listener until ctx is cancelled.
func (s *Server) ServeRelay(ctx context.Context, httpSrv *http.Server) error {
	go cmdsutil.ShutdownOnDone(ctx, httpSrv, shutdownGrace)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// relayedClient is the bucket of the client the relaying replica named.
func relayedClient(r *http.Request) (string, bool) {
	ip := net.ParseIP(r.Header.Get("X-Real-IP"))
	if ip == nil {
		return "", false
	}
	return "client:" + issuer.ClientPrefix(ip.String()), true
}

func relayedClientKey(r *http.Request) string {
	client, _ := relayedClient(r)
	return client
}

// handleRelayedTunnel serves a tunnel request another replica relayed, as
// handleTunnel serves one from the front door, charged to the client that
// replica named. A session or key this replica does not hold is refused,
// never relayed again.
func (s *Server) handleRelayedTunnel(w http.ResponseWriter, r *http.Request) {
	client, ok := relayedClient(r)
	if !ok {
		refuseUnread(w, http.StatusBadRequest, types.ErrorCodeInvalidRequest, "a relayed request names its client in X-Real-IP")
		return
	}
	id := r.Header.Get(sessionHeader)
	session, ok := s.lookupSession(id)
	if !ok {
		if s.routerKey.names(id) {
			s.serveKeyTunnel(w, r, client)
			return
		}
		refuseUnread(w, http.StatusUnauthorized, types.ErrorCodeChannelError, "no over-encryption session")
		return
	}
	defer s.releaseSession(session)
	s.serveTunnel(w, r, id, session, client)
}

// ownerTag is the tag of the replica that issued id, when that is another
// replica this one may relay to.
func (s *Server) ownerTag(id string) (replicaTag, bool) {
	var tag replicaTag
	if s.peers == nil {
		return tag, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || len(raw) != overenc.SessionIDBytes {
		return tag, false
	}
	copy(tag[:], raw)
	return tag, tag != s.tag
}

// relayTunnel passes r, still sealed, to the replica that owns its session
// and streams that replica's answer back. It holds tunnel budget for r as a
// local request does, from before it looks for the owner until the answer
// ends.
func (s *Server) relayTunnel(w http.ResponseWriter, r *http.Request, tag replicaTag) {
	rc, release, ok := s.admitTunnel(w, r, clientBucket(r))
	if !ok {
		return
	}
	defer release()
	defer s.endTunnelResponse(rc)
	owner, err := s.peers.find(r.Context(), tag)
	_ = rc.SetWriteDeadline(s.tunnelIODeadline())
	switch {
	case errors.Is(err, errNoOwner):
		refuseUnread(w, http.StatusUnauthorized, types.ErrorCodeChannelError, "no over-encryption session")
		return
	case errors.Is(err, errOwnerUnknown):
		refuseUnread(w, http.StatusServiceUnavailable, types.ErrorCodeTunnelBusy, "the replica that owns this session is not known yet; retry")
		return
	case err != nil:
		return // the client left
	}
	record, ok := s.readTunnelRecord(w, r, rc)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Relay.Timeout)
	defer cancel()
	resp, ok := s.sendToOwner(ctx, w, r, owner, record)
	if !ok {
		return
	}
	defer resp.Body.Close()
	if contentType := resp.Header.Get("Content-Type"); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.WriteHeader(resp.StatusCode)
	out := frameWriter{w: w, rc: rc, deadline: s.tunnelIODeadline}
	buf := make([]byte, tunnelReadBytes)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, err := out.Write(buf[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// sendToOwner posts record, r's sealed body, to owner's relay listener and
// returns the owner's response, or answers why there is none.
func (s *Server) sendToOwner(ctx context.Context, w http.ResponseWriter, r *http.Request, owner string, record []byte) (*http.Response, bool) {
	out, err := ownerRequest(ctx, r, owner, record)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, types.ErrorCodeInternal, "relay request")
		return nil, false
	}
	resp, err := s.relay.Do(out)
	if err == nil {
		return resp, true
	}
	// The upload and the owner may have outlasted the last write deadline.
	_ = http.NewResponseController(w).SetWriteDeadline(s.tunnelIODeadline())
	switch {
	case r.Context().Err() != nil:
	case errors.Is(err, routing.ErrNotReplica):
		s.log.Info("relay owner is not a replica of this router", "peer", owner, "error", err)
		writeErr(w, http.StatusUnauthorized, types.ErrorCodeChannelError, "no over-encryption session")
	case errors.Is(err, errPeerUnreachable):
		s.log.Warn("relay peer unreachable", "peer", owner, "error", err)
		writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeTunnelBusy, "the replica that owns this session cannot be reached; retry")
	default:
		s.log.Warn("relay failed", "peer", owner, "error", err)
		writeErr(w, http.StatusBadGateway, types.ErrorCodeRelayFailed, "the relay to the replica that owns this session failed; the request may have run: seal it again only if repeating it is safe")
	}
	return nil, false
}

// ownerRequest is the relayed copy of r for owner, carrying record and the
// headers the owner reads.
func ownerRequest(ctx context.Context, r *http.Request, owner string, record []byte) (*http.Request, error) {
	out, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+owner+relayTunnelPath, bytes.NewReader(record))
	if err != nil {
		return nil, err
	}
	out.Header.Set(sessionHeader, r.Header.Get(sessionHeader))
	out.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	out.Header.Set("X-Real-IP", clientAddress(r))
	for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Proto"} {
		if v := r.Header.Values(name); len(v) > 0 {
			out.Header[name] = v
		}
	}
	return out, nil
}

// endTunnelResponse flushes what remains on a fresh write deadline, since a
// slow upload may have outlived the last one, then clears the deadline, which
// would otherwise outlive the request on a kept-alive connection.
func (s *Server) endTunnelResponse(rc *http.ResponseController) {
	_ = rc.SetWriteDeadline(s.tunnelIODeadline())
	_ = rc.Flush() // a failed flush has no one left to tell
	_ = rc.SetWriteDeadline(time.Time{})
}
