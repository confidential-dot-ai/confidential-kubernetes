package routing

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

// gunicorn's default keep-alive timeout, a short one for a backend to have.
const gunicornKeepAlive = 2 * time.Second

// A reused connection closes unanswered, as when a keep-alive timeout fires under a request.
func closingOnReuse(t *testing.T, f *fixture) (address string) {
	var answeredConnections sync.Map
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection := r.RemoteAddr
		if _, reused := answeredConnections.LoadOrStore(connection, true); reused {
			closeUnanswered(t, w)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	testutil.ServeMeshBackend(ts, issueLeaf(t, f.mesh, "web"))
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return strings.TrimPrefix(ts.URL, "https://")
}

func closeUnanswered(t *testing.T, w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		t.Errorf("take over the backend connection: %v", err)
		return
	}
	conn.Close()
}

// The body is streamed, so the router cannot send the request twice.
func (f *fixture) postUnresendable() (status int) {
	body := strings.Repeat("b", rewindBodyBytes+1)
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", streamed{strings.NewReader(body)})
	r.ContentLength = int64(len(body))
	r.Host = testHost
	w := httptest.NewRecorder()
	f.proxy.ServeHTTP(w, r)
	return w.Code
}

// A backend closes a connection that has idled for its keep-alive timeout
// without saying so, and a POST the router sent on it is lost.
func TestPostAfterBackendKeepAliveTakesANewConnection(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.apply(t, simpleManifest(1, closingOnReuse(t, f)))
	if got := f.postUnresendable(); got != http.StatusOK {
		t.Fatalf("POST = %d, want 200", got)
	}
	time.Sleep(gunicornKeepAlive)
	if got := f.postUnresendable(); got != http.StatusOK {
		t.Fatalf("POST after %s idle = %d, want 200 on a new connection", gunicornKeepAlive, got)
	}
}
