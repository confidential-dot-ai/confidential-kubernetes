package taattest

import (
	"errors"
	"math"
	"time"

	"golang.org/x/time/rate"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
)

// Bounds on the request IDs replay windows remember. A window forgets IDs only
// as its holders' timestamps advance, so a holder pinning one timestamp grows
// it until a bound refuses: one session's window holds what the session's rate
// limit admits within the window (replayWindowIDs), and the replica about
// 256 MiB. A full replica takes room from the client over its fair share, as
// the session store does, with the floor (Server.minReplayShare) scaled from
// minShare sessions and never below one full window, so a client's one session
// at its own bound is never taken from. One window is at most
// maxReplayIDsPerSession, so the pool holds minShare full windows.
const (
	maxReplayIDsTotal      = 1 << 22
	maxReplayIDsPerSession = maxReplayIDsTotal / minShare
)

// replayWindowIDs is the bound on one session's replay window: the requests a
// session limited to limit and burst may have accepted within the window.
func replayWindowIDs(limit rate.Limit, burst int) int {
	return int(math.Ceil(float64(limit)*overenc.ReplayWindowSeconds)) + burst
}

// errSessionGone refuses a request whose session retired or ended after it
// was looked up.
var errSessionGone = errors.New("the session ended")

type establishedSession struct {
	// server is non-nil: ending the session erases it.
	server    *overenc.ServerSession
	bound     routing.Binding
	createdAt time.Time
	client    string
	// Guarded by Server.mu.
	lastUsed time.Time
	replay   *overenc.ReplayWindow
	// inFlight counts the requests looked up and not yet released.
	inFlight int
	ended    bool
}

// sweep evicts idle and over-age established sessions and expired attest-lb
// bindings.
func (s *Server) sweep() {
	s.bindings.prune()
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.sessions {
		if s.retired(v, now) {
			s.dropSession(k)
		}
	}
}

// retired reports whether entry is idle past SessionTTL or older than
// SessionMaxAge. Only an accepted request restarts the idle clock, so no
// amount of traffic keeps one request secret alive past SessionMaxAge.
func (s *Server) retired(entry *establishedSession, now time.Time) bool {
	return now.Sub(entry.lastUsed) > s.cfg.SessionTTL || now.Sub(entry.createdAt) > s.cfg.SessionMaxAge
}

// sessionRoom reports why a session for client may not be admitted.
// handleAttestPQ asks before it mints anything, and addSession decides again
// under the lock that inserts.
func (s *Server) sessionRoom(client string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionsBy.count(client) >= maxSessionsPerClient {
		return errSessionsFull
	}
	if len(s.sessions) >= maxSessions {
		if _, ok := s.sessionsBy.admit(maxSessions, client); !ok {
			return errStoreFull
		}
	}
	return nil
}

// addSession stores an established session under id. An established session is
// never evicted for a new one; a client at its own bound is refused.
func (s *Server) addSession(client, id string, entry establishedSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.sessions[id]; taken {
		return errSessionInUse
	}
	if s.sessionsBy.count(client) >= maxSessionsPerClient {
		return errSessionsFull
	}
	if len(s.sessions) >= maxSessions {
		over, ok := s.sessionsBy.admit(maxSessions, client)
		if !ok {
			return errStoreFull
		}
		s.dropSession(idlestSessionOf(s.sessions, s.sessionsBy.keys(over)))
	}
	entry.client = client
	entry.replay = overenc.NewReplayWindow(s.maxReplayIDs)
	s.sessions[id] = &entry
	s.sessionsBy.add(client, id)
	return nil
}

// lookupSession returns the live session id names for one request, dropping
// it if it retired. The caller releases it with releaseSession once the
// request's response ends. It does not restart the idle clock: only
// acceptRequest does.
func (s *Server) lookupSession(id string) (*establishedSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.sessions[id]
	if !ok {
		return nil, false
	}
	if s.retired(entry, time.Now()) {
		s.dropSession(id)
		return nil, false
	}
	entry.inFlight++
	return entry, true
}

// releaseSession ends a request lookupSession returned entry for.
func (s *Server) releaseSession(entry *establishedSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry.inFlight--
	eraseIfDone(entry)
}

// eraseIfDone erases entry's secrets once it has ended and no request holds
// it. The caller holds s.mu.
func eraseIfDone(entry *establishedSession) {
	if entry.ended && entry.inFlight == 0 {
		entry.server.Erase()
	}
}

// acceptRequest records an authenticated request in its session's replay
// window and restarts the session's idle clock, in one step under the store
// lock, so two copies of one request cannot both pass. It returns
// errSessionGone if the session retired or ended since lookupSession, and the
// window's refusal otherwise; a refusal changes nothing. clock is the service
// clock in Unix seconds. The window is asked before the replica makes room, so
// a request its own window refuses ends no other session.
func (s *Server) acceptRequest(id string, entry *establishedSession, req overenc.OpenedRequest, clock uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.sessions[id] != entry {
		return errSessionGone
	}
	if s.retired(entry, now) {
		s.dropSession(id)
		return errSessionGone
	}
	if err := entry.replay.Check(req.ID, req.Timestamp, clock); err != nil {
		return err
	}
	if !s.ensureReplayRoom(entry, req.Timestamp) {
		return overenc.ErrReplayWindowFull
	}
	before := entry.replay.Len()
	if err := entry.replay.Accept(req.ID, req.Timestamp, clock); err != nil {
		return err
	}
	s.countReplayIDs(entry.client, entry.replay.Len()-before)
	entry.lastUsed = now
	return nil
}

// ensureReplayRoom reports whether the replica can remember what entry's
// window grows by on accepting a request stamped at timestamp, ending another
// client's session to make room if needed. The caller holds s.mu.
func (s *Server) ensureReplayRoom(entry *establishedSession, timestamp uint64) bool {
	growth := entry.replay.Growth(timestamp)
	if growth <= 0 || s.replayIDs+growth <= maxReplayIDsTotal {
		return true
	}
	return s.makeReplayRoom(entry.client)
}

// makeReplayRoom ends the session with the largest replay window of the
// client holding the most request IDs, so that client, a client under its
// fair share, may grow by one. The share is the pool divided between the
// clients holding IDs and client, floored at s.minReplayShare. It reports false,
// ending nothing, when client is at its share or no other client is over it.
func (s *Server) makeReplayRoom(client string) bool {
	entitled := len(s.replayIDsBy)
	if s.replayIDsBy[client] == 0 {
		entitled++
	}
	share := max(maxReplayIDsTotal/entitled, s.minReplayShare)
	if s.replayIDsBy[client] >= share {
		return false
	}
	var top string
	for c, n := range s.replayIDsBy {
		if n > s.replayIDsBy[top] {
			top = c
		}
	}
	if s.replayIDsBy[top] <= share {
		return false
	}
	var largest string
	for id := range s.sessionsBy.keys(top) {
		if largest == "" || s.sessions[id].replay.Len() > s.sessions[largest].replay.Len() {
			largest = id
		}
	}
	s.dropSession(largest)
	return true
}

// countReplayIDs adds delta to the request IDs client's sessions remember.
func (s *Server) countReplayIDs(client string, delta int) {
	s.replayIDs += delta
	if s.replayIDsBy[client] += delta; s.replayIDsBy[client] == 0 {
		delete(s.replayIDsBy, client)
	}
}

// endSession ends the session id names as its lifetime would: requests holding
// it finish, and its secrets are erased after the last.
func (s *Server) endSession(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropSession(id)
}

func (s *Server) dropSession(id string) {
	entry, ok := s.sessions[id]
	if !ok {
		return
	}
	delete(s.sessions, id)
	s.sessionsBy.remove(entry.client, id)
	s.countReplayIDs(entry.client, -entry.replay.Len())
	// A handler still holding entry finds it gone and must not keep the
	// uncounted window alive.
	entry.replay = nil
	entry.ended = true
	eraseIfDone(entry)
}

func idlestSessionOf(sessions map[string]*establishedSession, held map[string]struct{}) string {
	var chosen string
	var at time.Time
	for id := range held {
		entry, ok := sessions[id]
		if !ok {
			continue
		}
		if at.IsZero() || entry.lastUsed.Before(at) {
			chosen, at = id, entry.lastUsed
		}
	}
	return chosen
}
