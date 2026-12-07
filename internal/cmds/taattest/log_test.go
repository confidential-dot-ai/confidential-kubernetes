package taattest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

// fakeTA answers the replica set API: chain two entries a page, the paths it
// holds as they are, and status for the others.
type fakeTA struct {
	mu      sync.Mutex
	chain   []cdschain.Entry
	answers map[string]string
	status  int
	asked   []string
}

func (f *fakeTA) Get(_ context.Context, path string) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, path)
	rec := httptest.NewRecorder()
	switch from, isChain := strings.CutPrefix(path, taha.ChainPath+"?from="); {
	case f.status != 0:
		rec.WriteHeader(f.status)
	case isChain && f.chain != nil:
		n, _ := strconv.Atoi(from)
		_ = json.NewEncoder(rec).Encode(taha.Chain{Entries: f.chain[min(n, len(f.chain)):min(n+2, len(f.chain))]})
	case f.answers[path] != "":
		_, _ = rec.WriteString(f.answers[path])
	default:
		rec.WriteHeader(http.StatusNotFound)
	}
	return rec.Result(), nil
}

func (f *fakeTA) set(chain []cdschain.Entry, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chain, f.status, f.asked = chain, status, nil
}

// testChain is n signed entries, each following the one before.
func testChain(t *testing.T, cluster string, n int) []cdschain.Entry {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var chain []cdschain.Entry
	for i := range n {
		body := cdschain.Body{Cluster: cluster, Seq: uint64(i), Type: cdschain.TypeRoutes, Payload: json.RawMessage(`{}`)}
		if i > 0 {
			body.Prev = chain[i-1].Hash()
		}
		e, err := cdschain.Sign(key, body)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, e)
	}
	return chain
}

// readLog reads the published chain page by page from seq from.
func readLog(t *testing.T, base string, from int) []cdschain.Entry {
	t.Helper()
	var all []cdschain.Entry
	for {
		resp, body := relayGet(t, base+logPath+"?from="+strconv.Itoa(from+len(all)))
		var page taha.Chain
		if err := json.Unmarshal([]byte(body), &page); resp.StatusCode != http.StatusOK || err != nil {
			t.Fatalf("GET %s = %d %q", logPath, resp.StatusCode, body)
		}
		if len(page.Entries) == 0 {
			return all
		}
		all = append(all, page.Entries...)
	}
}

func relayServer(t *testing.T, ta *fakeTA) *httptest.Server {
	t.Helper()
	return relayServerPublishing(t, ta, true)
}

func relayServerPublishing(t *testing.T, ta *fakeTA, publish bool) *httptest.Server {
	t.Helper()
	srv := NewServer(Config{Routes: testRouter{State: routing.NewState(routing.StateConfig{MeshCAs: noMeshCAs})}, Bindings: NewBindings(), Log: ta, PublishRoutes: publish})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func relayGet(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// The router serves its copy of the chain and the evidence, so however many
// clients read, the Trust Authority is asked once per refresh.
func TestPublicationServesACopy(t *testing.T) {
	ta := &fakeTA{chain: testChain(t, "lane", 5), answers: map[string]string{taha.CAEvidencePath: `{"evidence":"e"}`}}
	ts := relayServer(t, ta)
	for range 50 {
		if got := readLog(t, ts.URL, 0); !slices.EqualFunc(got, ta.chain, func(a, b cdschain.Entry) bool { return a.Hash() == b.Hash() }) {
			t.Fatalf("published chain = %d entries, want the Trust Authority's %d", len(got), len(ta.chain))
		}
		if resp, body := relayGet(t, ts.URL+caEvidencePath); resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != ta.answers[taha.CAEvidencePath] || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s = %d %q, want 200 %q no-store", caEvidencePath, resp.StatusCode, body, ta.answers[taha.CAEvidencePath])
		}
	}
	if n := slices.Index(ta.asked[1:], taha.CAEvidencePath); n >= 0 || len(ta.asked) != 5 {
		t.Errorf("the Trust Authority was asked %v, want one refresh: the evidence, then the chain", ta.asked)
	}
	if got := readLog(t, ts.URL, 3); len(got) != 2 {
		t.Errorf("published chain from 3 = %d entries, want 2", len(got))
	}
	if resp, _ := relayGet(t, ts.URL+logPath+"?from=x"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("GET %s?from=x = %d, want 400", logPath, resp.StatusCode)
	}
}

// A refresh reads only the entries after the copy's, reads another chain
// again from its genesis, and keeps the copy when the Trust Authority fails.
func TestPublicationRefresh(t *testing.T) {
	chain := testChain(t, "lane", 5)
	ta := &fakeTA{chain: chain[:3], answers: map[string]string{taha.CAEvidencePath: `{}`}}
	p := newPublication(ta)
	read := func() []cdschain.Entry {
		t.Helper()
		p.fetched = time.Time{}
		_, entries, _, err := p.current(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return entries
	}
	read()
	ta.set(chain, 0)
	if got := read(); len(got) != 5 || ta.asked[1] != taha.ChainPath+"?from=3" {
		t.Errorf("after the chain grew: %d entries, asked %v; want 5, read from 3", len(got), ta.asked)
	}
	other := testChain(t, "lane", 7)
	ta.set(other, 0)
	if got := read(); len(got) != 7 || got[0].Hash() != other[0].Hash() {
		t.Errorf("after the Trust Authority's chain changed: %d entries; want its 7", len(got))
	}
	ta.set(other, http.StatusInternalServerError)
	if got := read(); len(got) != 7 {
		t.Errorf("with the Trust Authority failing: %d entries; want the 7 held", len(got))
	}
}

// Without route publication the chain, which carries the route manifest, is
// not relayed; the mesh CA evidence still is.
func TestRelayPublishesTheChainOnlyWithTheRoutes(t *testing.T) {
	ta := &fakeTA{answers: map[string]string{taha.ChainPath + "?from=0": `{}`, taha.CAEvidencePath: `{}`}}
	ts := relayServerPublishing(t, ta, false)
	if resp, _ := relayGet(t, ts.URL+logPath); resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET %s without route publication = %d, want 404", logPath, resp.StatusCode)
	}
	if resp, _ := relayGet(t, ts.URL+caEvidencePath); resp.StatusCode != http.StatusOK {
		t.Errorf("GET %s without route publication = %d, want 200", caEvidencePath, resp.StatusCode)
	}
}

// Holding no copy, a router whose Trust Authority is no replica set, or serves
// nothing yet, tells it apart from one that failed.
func TestRelayStatuses(t *testing.T) {
	for _, tt := range []struct{ upstream, want int }{
		{http.StatusNotFound, http.StatusNotFound},
		{http.StatusServiceUnavailable, http.StatusServiceUnavailable},
		{http.StatusInternalServerError, http.StatusBadGateway},
	} {
		resp, _ := relayGet(t, relayServer(t, &fakeTA{status: tt.upstream}).URL+caEvidencePath)
		if resp.StatusCode != tt.want {
			t.Errorf("upstream %d: GET %s = %d, want %d", tt.upstream, caEvidencePath, resp.StatusCode, tt.want)
		}
	}
}

// A manifest route cannot shadow the relay.
func TestRelayPathsAreReserved(t *testing.T) {
	m, err := routes.Parse([]byte(`{"schema":"c8s.routes/v1","revision":1,"notBefore":"2020-01-01T00:00:00Z","maxAgeSeconds":3600,"hosts":{"a.example":{"routes":[` +
		`{"path":"/.well-known/c8s/log","match":"exact","backend":{"address":"10.0.0.1:80","workload":"w"}},` +
		`{"path":"/.well-known/c8s/ca-evidence","match":"exact","backend":{"address":"10.0.0.1:80","workload":"w"}}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	table := routes.Compile(m, defaultReservedPaths)
	for _, path := range []string{logPath, logPath + "?from=1", caEvidencePath} {
		if _, _, ok := table.Select(httptest.NewRequest(http.MethodGet, "http://a.example"+path, nil)); ok {
			t.Errorf("a manifest route selects %s", path)
		}
	}
}
