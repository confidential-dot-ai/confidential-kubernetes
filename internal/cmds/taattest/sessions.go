package taattest

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
)

// sessionEpoch is the monotonic origin for establishedSession.lastUsed offsets.
var sessionEpoch = time.Now()

type establishedSession struct {
	channel   *overenc.Channel
	bound     routing.Binding
	createdAt time.Time
	client    string
	lastUsed  atomic.Int64 // nanoseconds relative to sessionEpoch
}

func newEstablishedSession(client string, channel *overenc.Channel, bound routing.Binding, createdAt, lastUsed time.Time) *establishedSession {
	entry := &establishedSession{
		channel:   channel,
		bound:     bound,
		createdAt: createdAt,
		client:    client,
	}
	entry.lastUsed.Store(int64(lastUsed.Sub(sessionEpoch)))
	return entry
}

func (e *establishedSession) lastUsedAt() time.Time {
	return sessionEpoch.Add(time.Duration(e.lastUsed.Load()))
}

// touch advances lastUsed monotonically so a preempted caller cannot rewind it.
func (e *establishedSession) touch(now time.Time) {
	next := int64(now.Sub(sessionEpoch))
	for {
		cur := e.lastUsed.Load()
		if next <= cur {
			return
		}
		if e.lastUsed.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (s *Server) sessionExpired(entry *establishedSession, now time.Time) bool {
	return now.Sub(entry.lastUsedAt()) > s.cfg.SessionTTL || now.Sub(entry.createdAt) > s.cfg.SessionMaxAge
}

// sweep evicts idle and over-age established sessions and expired attest-lb
// bindings.
func (s *Server) sweep() {
	s.bindings.prune()
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions.Range(func(k, v any) bool {
		if s.sessionExpired(v.(*establishedSession), now) {
			s.dropSession(k.(string))
		}
		return true
	})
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
	if s.numSessions >= maxSessions {
		if _, ok := s.sessionsBy.admit(maxSessions, client); !ok {
			return errStoreFull
		}
	}
	return nil
}

// addSession stores an established channel under id. An established session is
// never evicted for a new one; a client at its own bound is refused.
func (s *Server) addSession(id string, entry *establishedSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.sessions.Load(id); taken {
		return errSessionInUse
	}
	if s.sessionsBy.count(entry.client) >= maxSessionsPerClient {
		return errSessionsFull
	}
	if s.numSessions >= maxSessions {
		over, ok := s.sessionsBy.admit(maxSessions, entry.client)
		if !ok {
			return errStoreFull
		}
		s.dropSession(idlestSessionOf(&s.sessions, s.sessionsBy.keys(over)))
	}
	s.sessions.Store(id, entry)
	s.numSessions++
	s.sessionsBy.add(entry.client, id)
	return nil
}

// useSession returns the session id names, refreshing its idle deadline. An
// idle-expired or over-age session is dropped and reported as absent: use
// refreshes the idle deadline but never the absolute one, so no amount of
// traffic keeps one key schedule alive past SessionMaxAge.
func (s *Server) useSession(id string) (*establishedSession, bool) {
	v, ok := s.sessions.Load(id)
	if !ok {
		return nil, false
	}
	entry := v.(*establishedSession)
	now := time.Now()
	if s.sessionExpired(entry, now) {
		s.expireSession(id, entry)
		return nil, false
	}
	entry.touch(now)
	return entry, true
}

// expireSession drops target under mu only if it still occupies id and remains
// expired.
func (s *Server) expireSession(id string, target *establishedSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions.Load(id)
	if !ok || v.(*establishedSession) != target {
		return
	}
	if !s.sessionExpired(target, time.Now()) {
		return
	}
	s.dropSession(id)
}

func (s *Server) endSession(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropSession(id)
}

func (s *Server) dropSession(id string) {
	v, loaded := s.sessions.LoadAndDelete(id)
	if !loaded {
		return
	}
	entry := v.(*establishedSession)
	s.numSessions--
	s.sessionsBy.remove(entry.client, id)
}

func idlestSessionOf(sessions *sync.Map, held map[string]struct{}) string {
	var chosen string
	var at time.Time
	for id := range held {
		v, ok := sessions.Load(id)
		if !ok {
			continue
		}
		lastUsed := v.(*establishedSession).lastUsedAt()
		if chosen == "" || lastUsed.Before(at) {
			chosen, at = id, lastUsed
		}
	}
	return chosen
}
