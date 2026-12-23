package routing

import (
	"net/http"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

func TestLongKeepAliveWorkloads(t *testing.T) {
	t.Parallel()
	names := []string{"web"}
	pools := NewTransports(TransportConfig{LongKeepAliveWorkloads: names})
	names[0] = "web-api"
	for _, tc := range []struct {
		backend routes.Backend
		want    time.Duration
	}{
		{routes.Backend{Workload: "web"}, 10 * time.Second},
		{routes.Backend{Workload: "web-api"}, time.Second},
		{routes.Backend{Workload: "web", AgentLabel: "agent"}, time.Second},
		{routes.Backend{Address: "web:443", ServerName: "web"}, time.Second},
	} {
		unpinned := pools.For(tc.backend)
		pinned, ok := pools.ForRouterDigest(tc.backend, "")
		if !ok {
			t.Fatalf("unexpected digest mismatch for %+v", tc.backend)
		}
		if unpinned.IdleConnTimeout != tc.want || pinned.IdleConnTimeout != tc.want {
			t.Errorf("%+v: unpinned idle timeout %s, pinned %s, want %s", tc.backend, unpinned.IdleConnTimeout, pinned.IdleConnTimeout, tc.want)
		}
	}
}

func TestLongKeepAliveReusesIdleConnection(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.transports.cfg.LongKeepAliveWorkloads = []string{"web"}
	web := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
	f.apply(t, simpleManifest(1, web.addr()))
	if got := f.get("/").Code; got != http.StatusOK {
		t.Fatalf("GET = %d, want 200", got)
	}
	first := web.seen().remoteAddr
	time.Sleep(2 * time.Second)
	if got := f.get("/").Code; got != http.StatusOK {
		t.Fatalf("GET after idle = %d, want 200", got)
	}
	if got := web.seen().remoteAddr; got != first {
		t.Errorf("backend connection changed from %s to %s after 2 seconds idle", first, got)
	}
}
