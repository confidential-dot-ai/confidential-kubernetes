package taattest

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
)

// sessionAt builds a test session without a channel for store-level tests.
func sessionAt(client string, created, lastUsed time.Time) *establishedSession {
	return newEstablishedSession(client, nil, routing.Binding{}, created, lastUsed)
}

func TestUseSessionRefreshesIdleTTLWithinMaxAge(t *testing.T) {
	srv := NewServer(Config{SessionTTL: 80 * time.Millisecond, SessionMaxAge: 180 * time.Millisecond, Bindings: NewBindings()})
	now := time.Now()
	// Start near SessionTTL so repeated touches must refresh lastUsed to stay live.
	if err := srv.addSession("s1", sessionAt("client:a", now, now.Add(-60*time.Millisecond))); err != nil {
		t.Fatal(err)
	}

	// Touch before the remaining 20ms idle window lapses, then confirm it stays
	// live past the original idle deadline.
	if _, ok := srv.useSession("s1"); !ok {
		t.Fatal("initial useSession failed")
	}
	time.Sleep(40 * time.Millisecond)
	if _, ok := srv.useSession("s1"); !ok {
		t.Fatal("useSession did not extend idle deadline")
	}

	// Place another session just under SessionMaxAge with a fresh lastUsed so
	// SessionMaxAge fires well before SessionTTL.
	aged := sessionAt("client:a", time.Now().Add(-160*time.Millisecond), time.Now())
	if err := srv.addSession("s2", aged); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, ok := srv.useSession("s2"); ok {
		t.Fatal("useSession admitted a session past SessionMaxAge")
	}
	if _, live := srv.sessions.Load("s2"); live {
		t.Fatal("over-age session remained in store")
	}
}

func TestBackdatedSessionExpires(t *testing.T) {
	srv := NewServer(Config{SessionTTL: time.Minute, SessionMaxAge: time.Hour, Bindings: NewBindings()})
	past := sessionEpoch.Add(-2 * time.Minute)
	if err := srv.addSession("use-expired", sessionAt("client:a", time.Now(), past)); err != nil {
		t.Fatal(err)
	}
	if err := srv.addSession("sweep-expired", sessionAt("client:a", time.Now(), past)); err != nil {
		t.Fatal(err)
	}

	if _, ok := srv.useSession("use-expired"); ok {
		t.Fatal("useSession admitted a session whose lastUsed precedes sessionEpoch")
	}
	srv.sweep()
	if got := srv.sessionCount(); got != 0 {
		t.Fatalf("sessionCount after use + sweep = %d, want 0", got)
	}
}

func TestExpireSessionPreservesReplacedOrRefreshedEntry(t *testing.T) {
	srv := NewServer(Config{SessionTTL: 50 * time.Millisecond, SessionMaxAge: time.Hour, Bindings: NewBindings()})
	now := time.Now()
	stale := sessionAt("client:a", now, now.Add(-time.Minute))
	if err := srv.addSession("reused", stale); err != nil {
		t.Fatal(err)
	}
	srv.endSession("reused")
	replacement := sessionAt("client:b", now, now)
	if err := srv.addSession("reused", replacement); err != nil {
		t.Fatal(err)
	}

	// A delayed expiry of the replaced pointer must leave the new entry intact.
	srv.expireSession("reused", stale)
	if _, ok := srv.useSession("reused"); !ok {
		t.Fatal("expireSession dropped the replacement session")
	}
	if got := srv.sessionCount(); got != 1 {
		t.Fatalf("sessionCount = %d, want 1", got)
	}

	// A delayed expiry of an entry refreshed before mu was taken must keep it.
	entry := sessionAt("client:a", now, now.Add(-time.Minute))
	if err := srv.addSession("refreshed", entry); err != nil {
		t.Fatal(err)
	}
	entry.touch(time.Now())
	srv.expireSession("refreshed", entry)
	if _, ok := srv.useSession("refreshed"); !ok {
		t.Fatal("expireSession dropped a session that was concurrently refreshed")
	}
}

func TestTouchIsMonotonic(t *testing.T) {
	now := time.Now()
	entry := sessionAt("client:a", now, now)
	later := now.Add(time.Minute)
	entry.touch(later)
	entry.touch(now.Add(time.Second))
	if got := entry.lastUsedAt(); !got.Equal(later) {
		t.Fatalf("lastUsedAt regressed to %v, want %v", got, later)
	}
}

func TestIdlestSessionOfReflectsTouch(t *testing.T) {
	now := time.Now()
	var sessions sync.Map
	first := sessionAt("client:a", now, now.Add(-time.Hour))
	second := sessionAt("client:a", now, now.Add(-time.Minute))
	sessions.Store("first", first)
	sessions.Store("second", second)
	held := map[string]struct{}{"first": {}, "second": {}}

	if got := idlestSessionOf(&sessions, held); got != "first" {
		t.Fatalf("idlestSessionOf before touch = %q, want first", got)
	}
	first.touch(now)
	if got := idlestSessionOf(&sessions, held); got != "second" {
		t.Fatalf("idlestSessionOf after touch = %q, want second", got)
	}
}

func TestSessionsConcurrentAccessKeepsAccountingExact(t *testing.T) {
	srv := NewServer(Config{SessionTTL: 2 * time.Millisecond, SessionMaxAge: time.Hour, Bindings: NewBindings()})
	const workers = 8
	const sharedIDs = 6
	const iters = 150

	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			client := fmt.Sprintf("client:%d", w%3)
			req := httptest.NewRequest(http.MethodPost, tunnelEndpoint, nil)
			req.RemoteAddr = "127.0.0.1:5555"
			req.Header.Set("X-Real-IP", fmt.Sprintf("198.51.100.%d", w+1))
			for i := range iters {
				id := fmt.Sprintf("shared-%d", (w+i)%sharedIDs)
				now := time.Now()
				lastUsed := now
				if i%7 == 0 {
					lastUsed = now.Add(-3 * time.Millisecond)
				}
				_ = srv.addSession(id, sessionAt(client, now, lastUsed))
				req.Header.Set(sessionHeader, id)
				_ = srv.tunnelKey(req)
				_, _ = srv.useSession(id)
				if i%5 == 0 {
					srv.sweep()
				}
				if i%11 == 0 {
					srv.endSession(id)
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()

	srv.mu.Lock()
	defer srv.mu.Unlock()
	mapCount := 0
	srv.sessions.Range(func(_, _ any) bool {
		mapCount++
		return true
	})
	holderCount := 0
	for client := range srv.sessionsBy.byClient {
		holderCount += srv.sessionsBy.count(client)
	}
	if srv.numSessions != mapCount || srv.numSessions != holderCount {
		t.Fatalf("accounting mismatch: numSessions=%d map=%d holders=%d", srv.numSessions, mapCount, holderCount)
	}
}

func BenchmarkTunnelKeyParallel(b *testing.B) {
	srv := NewServer(Config{})
	now := time.Now()
	ids := make([]string, 1024)
	for i := range ids {
		ids[i] = fmt.Sprintf("session-%d", i)
		if err := srv.addSession(ids[i], sessionAt(fmt.Sprintf("client:%d", i/maxSessionsPerClient), now, now)); err != nil {
			b.Fatal(err)
		}
	}

	b.Run("spread", func(b *testing.B) {
		var worker atomic.Uint64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			req := httptest.NewRequest(http.MethodPost, tunnelEndpoint, nil)
			req.RemoteAddr = "127.0.0.1:5555"
			req.Header.Set("X-Real-IP", "203.0.113.7")
			i := worker.Add(1) * 13
			for pb.Next() {
				req.Header.Set(sessionHeader, ids[i&1023])
				_ = srv.tunnelKey(req)
				i++
			}
		})
	})

	b.Run("hot", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			req := httptest.NewRequest(http.MethodPost, tunnelEndpoint, nil)
			req.RemoteAddr = "127.0.0.1:5555"
			req.Header.Set("X-Real-IP", "203.0.113.7")
			req.Header.Set(sessionHeader, ids[0])
			for pb.Next() {
				_ = srv.tunnelKey(req)
			}
		})
	})
}

func BenchmarkUseSessionParallel(b *testing.B) {
	srv := NewServer(Config{})
	now := time.Now()
	ids := make([]string, 1024)
	for i := range ids {
		ids[i] = fmt.Sprintf("session-%d", i)
		if err := srv.addSession(ids[i], sessionAt(fmt.Sprintf("client:%d", i/maxSessionsPerClient), now, now)); err != nil {
			b.Fatal(err)
		}
	}

	b.Run("spread", func(b *testing.B) {
		var worker atomic.Uint64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			i := worker.Add(1) * 13
			for pb.Next() {
				if _, ok := srv.useSession(ids[i&1023]); !ok {
					b.Error("live session missing")
					return
				}
				i++
			}
		})
	})

	b.Run("hot", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if _, ok := srv.useSession(ids[0]); !ok {
					b.Error("live session missing")
					return
				}
			}
		})
	})
}
