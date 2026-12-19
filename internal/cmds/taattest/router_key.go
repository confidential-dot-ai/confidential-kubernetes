package taattest

import (
	"bytes"
	"encoding/base64"
	"math"
	"net/http"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/server"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// Bounds on the replay IDs the router key keeps for all its senders. A
// timestamp is accepted from one window behind the service clock to the clock
// lead ahead of it, and an ID is kept until an accepted timestamp leads its
// own by a window, so the IDs kept at once were all accepted within two
// windows and the clock lead. A key request belongs to no session: only the
// client limiter meters it, so one client keeps at most
// keyReplayIDsPerClient. The window holds keyWindowClients such clients, up
// to maxKeyReplayIDs: at about 64 bytes an ID that is 256 MiB, as much as the
// session replay pool, so the replica's replay IDs stay under 512 MiB. At the
// default client limits one client keeps 604 000 IDs, so the window is the
// cap and holds about seven.
const (
	keyWindowClients = 8
	maxKeyReplayIDs  = maxReplayIDsTotal
	// maxKeyReplayIDsPerClient bounds the client limits, so that no one
	// client fills the key's window alone.
	maxKeyReplayIDsPerClient = maxKeyReplayIDs / 2
)

// keyReplayIDsPerClient is how many IDs one client limited to limit and burst
// can make the key's window keep.
func keyReplayIDsPerClient(limit rate.Limit, burst int) float64 {
	return math.Ceil(float64(limit)*(2*overenc.ReplayWindowSeconds+overenc.MaxClockAheadSeconds)) + float64(burst)
}

// keyReplayWindowIDs is the bound on the key's window under client limits
// limit and burst.
func keyReplayWindowIDs(limit rate.Limit, burst int) int {
	ids := keyWindowClients * keyReplayIDsPerClient(limit, burst)
	if !(ids < maxKeyReplayIDs) { // also catches NaN and +Inf
		return maxKeyReplayIDs
	}
	return int(ids)
}

// routerKey is the replica's router key and the replay state its senders
// share.
type routerKey struct {
	id  string // base64url, as X-C8s-Session carries it
	key *overenc.RouterKey
	// born is the wall time at generation and since the monotonic time
	// elapsed since: together the key's clock, which a host that sets the
	// wall clock back cannot set back.
	born  time.Time
	since func() time.Duration

	mu      sync.Mutex
	replay  *overenc.ReplayWindow
	stopped bool
}

// newRouterKey generates a key whose window keeps at most maxIDs replay IDs.
func newRouterKey(keyID []byte, maxIDs int) *routerKey {
	key, err := overenc.GenerateRouterKey(keyID)
	if err != nil {
		panic("taattest: " + err.Error()) // crypto/rand does not fail
	}
	born := time.Now()
	return &routerKey{
		id:     base64.RawURLEncoding.EncodeToString(keyID),
		key:    key,
		born:   born,
		since:  func() time.Duration { return time.Since(born) },
		replay: overenc.NewKeyReplayWindow(maxIDs),
	}
}

// clock is the key's service clock in Unix seconds.
func (k *routerKey) clock() uint64 {
	return uint64(max(k.born.Add(k.since()).Unix(), 0))
}

// names reports whether id is this replica's key ID while it holds the key.
func (k *routerKey) names(id string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return id == k.id && !k.stopped
}

// accept records req in the key's replay window, or returns the window's
// refusal, or errSessionGone once the key is erased.
func (k *routerKey) accept(req overenc.KeyRequest, clock uint64) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.stopped {
		return errSessionGone
	}
	return k.replay.Accept(req.ReplayID, req.Timestamp, clock)
}

// erase drops the decapsulation key when the server stops.
func (k *routerKey) erase() {
	k.mu.Lock()
	k.stopped = true
	k.mu.Unlock()
	k.key.Erase()
}

// bundle is the key as the bundle of the handshake whose transcript hash is
// transcriptHash carries it: the leaf signs the key statement.
func (k *routerKey) bundle(identity *meshIdentity, transcriptHash []byte) (*types.RouterKey, error) {
	keyID, ek := k.key.ID(), k.key.EncapsulationKey()
	statement, err := overenc.RouterKeyStatement(keyID, ek, transcriptHash)
	if err != nil {
		return nil, err
	}
	proof, err := identity.sign(statement)
	if err != nil {
		return nil, err
	}
	return &types.RouterKey{
		KeyID:   k.id,
		XWingEK: base64.RawURLEncoding.EncodeToString(ek),
		Proof:   base64.RawURLEncoding.EncodeToString(proof),
	}, nil
}

// newSessionID is this replica's tag followed by random bytes, never its key
// ID.
func (s *Server) newSessionID() []byte {
	for {
		id := make([]byte, overenc.SessionIDBytes)
		copy(id, s.tag[:])
		_, _ = s.random.Read(id[replicaTagBytes:]) // crypto/rand.Read never returns an error
		if s.routerKey == nil || !bytes.Equal(id, s.routerKey.key.ID()) {
			return id
		}
	}
}

// serveKeyTunnel serves a key request, charging its in-flight budget to
// client. It holds to the digests the request names and to nothing else.
func (s *Server) serveKeyTunnel(w http.ResponseWriter, r *http.Request, client string) {
	defer s.metrics.serving(pathRouterKey)()
	if _, ok := s.admitRoutes(w, refuseUnread); !ok {
		s.metrics.refuse(pathRouterKey, refusedRoutesUnavailable)
		return
	}
	if s.cfg.ExpectedWorkload != "" {
		identity, err := s.meshIdentity()
		if err != nil {
			s.metrics.refuse(pathRouterKey, refusedBindingUnavailable)
			s.log.Warn("mesh identity unavailable; refusing key request", "error_class", server.ErrorClass(err))
			writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeBindingUnavailable, "mesh identity unavailable")
			return
		}
		if _, reason, detail := s.checkExpectedWorkload(identity.leaf); reason != "" {
			s.metrics.refuse(pathRouterKey, refusedBindingUnavailable)
			s.log.Warn("mesh identity stamp check refused key request", append([]any{"reason", reason}, detail...)...)
			writeErr(w, http.StatusServiceUnavailable, types.ErrorCodeBindingUnavailable, reason)
			return
		}
	}
	rc, release, ok := s.admitTunnel(w, r, client, pathRouterKey)
	if !ok {
		return
	}
	defer release()
	defer s.endTunnelResponse(rc)

	sealed, ok := s.readTunnelRecord(w, r, rc, pathRouterKey)
	if !ok {
		return
	}
	req, err := s.routerKey.key.OpenRequest(sealed)
	s.metrics.decapsulated(err)
	if err != nil {
		s.metrics.refuse(pathRouterKey, refusedDecrypt)
		writeErr(w, http.StatusBadRequest, types.ErrorCodeChannelError, "decrypt failed")
		return
	}
	defer req.Session.Erase()
	frames, err := req.Session.NewResponseWriter(frameWriter{w: w, rc: rc, deadline: s.tunnelIODeadline}, req.OpenedRequest)
	if err != nil {
		s.metrics.refuse(pathRouterKey, refusedInternal)
		s.log.Error("start tunnel response", "status", http.StatusInternalServerError, "code", types.ErrorCodeInternal, "stage", "response_seal", "error_class", routing.ErrorClass(err))
		writeErr(w, http.StatusInternalServerError, types.ErrorCodeInternal, "response sealing failed")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	resp, refusal := s.routeKeyRequest(r, req)
	if refusal != nil {
		s.metrics.refuse(pathRouterKey, sealedRefusal(*refusal))
		s.log.Info("tunnel request refused", "status", refusal.Status, "code", refusal.Code)
		if err := frames.WriteRefusal(*refusal); err != nil {
			s.log.Warn("tunnel refusal not sent", "status", refusal.Status, "code", refusal.Code, "stage", "refusal_write", "error_class", routing.ErrorClass(err))
		}
		return
	}
	defer resp.Body.Close()
	s.streamTunnelResponse(frames, resp)
}

// routeKeyRequest accepts req and forwards it under the digests it names, or
// returns the refusal to seal. A digest refusal ends nothing: there is no
// session.
func (s *Server) routeKeyRequest(r *http.Request, req overenc.KeyRequest) (routing.TunnelResponse, *types.TunnelRefusal) {
	env, err := overenc.DecodeKeyRequest(req.Plaintext)
	if err != nil {
		return routing.TunnelResponse{}, &types.TunnelRefusal{Status: http.StatusBadRequest, Code: types.ErrorCodeChannelError}
	}
	clock := s.routerKey.clock()
	if refusal := acceptRefusal(s.routerKey.accept(req, clock), clock); refusal != nil {
		return routing.TunnelResponse{}, refusal
	}
	env.Headers = setHeaderField(env.Headers, routing.ExporterHeader,
		base64.RawURLEncoding.EncodeToString(req.Session.Exporter()))
	return s.forwardTunnelRequest(r, env, routing.Binding{})
}
