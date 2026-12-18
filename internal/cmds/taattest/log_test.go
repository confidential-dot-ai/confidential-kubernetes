package taattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

// fakeTA answers the replica set API: chain two entries a page under its
// head, the paths it holds as they are, and status for the others. failing
// answers a path, query aside, with its status.
type fakeTA struct {
	mu      sync.Mutex
	chain   []cdschain.Entry
	answers map[string]string
	status  int
	failing map[string]int
	asked   []string
}

func (f *fakeTA) Get(_ context.Context, path string) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, path)
	rec := httptest.NewRecorder()
	route, _, _ := strings.Cut(path, "?")
	switch from, isChain := strings.CutPrefix(path, taha.ChainPath+"?from="); {
	case f.status != 0:
		rec.WriteHeader(f.status)
	case f.failing[route] != 0:
		rec.WriteHeader(f.failing[route])
	case isChain && f.chain != nil:
		n, _ := strconv.Atoi(from)
		page := taha.Chain{Entries: f.chain[min(n, len(f.chain)):min(n+2, len(f.chain))]}
		if len(f.chain) > 0 {
			page.Head = cdschain.Head{Seq: uint64(len(f.chain) - 1), Hash: f.chain[len(f.chain)-1].Hash()}
		}
		_ = json.NewEncoder(rec).Encode(page)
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
	t.Parallel()
	chain := testChain(t, "lane", 5)
	ta := &fakeTA{chain: chain, answers: map[string]string{taha.CAEvidencePath: evidenceOf(t, chain, 4, 1)}}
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
	t.Parallel()
	chain := testChain(t, "lane", 5)
	ta := &fakeTA{chain: chain[:3], answers: map[string]string{taha.CAEvidencePath: `{}`}}
	p := newPublication(ta)
	read := func() []cdschain.Entry {
		t.Helper()
		p.fetched = time.Time{}
		chain, err := p.currentChain(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return chain.Entries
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

// forkChain is prefix followed by n entries signed apart from the ones a
// chain made by testChain holds at the same seqs.
func forkChain(t *testing.T, prefix []cdschain.Entry, n int) []cdschain.Entry {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	chain := slices.Clone(prefix)
	for range n {
		seq := len(chain)
		body := cdschain.Body{Cluster: "lane", Seq: uint64(seq), Prev: chain[seq-1].Hash(), Type: cdschain.TypeRoutes, Payload: json.RawMessage(`{"fork":true}`)}
		e, err := cdschain.Sign(key, body)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, e)
	}
	return chain
}

// The copy follows a Trust Authority whose chain no longer extends it, as
// after a fork resolution or a re-root, and is kept while the Trust Authority
// serves a prefix of it, as a replica that is behind or only just cut does.
func TestPublicationFollowsAChainThatDroppedEntries(t *testing.T) {
	t.Parallel()
	held := testChain(t, "lane", 6)
	tests := []struct {
		name      string
		chain     []cdschain.Entry
		wantChain []cdschain.Entry
	}{
		{name: "behind_or_cut", chain: held[:3], wantChain: held},
		{name: "cut_then_extended", chain: forkChain(t, held[:3], 1)},
		{name: "cut_then_regrown_to_the_same_length", chain: forkChain(t, held[:3], 3)},
		{name: "rerooted_shorter", chain: forkChain(t, testChain(t, "lane-rerooted", 1), 1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ta := &fakeTA{chain: held, answers: map[string]string{taha.CAEvidencePath: evidenceOf(t, held, 5, 1)}}
			p := newPublication(ta)
			if _, err := p.currentEvidence(t.Context()); err != nil {
				t.Fatal(err)
			}
			head := len(tt.chain) - 1
			ta.set(tt.chain, 0)
			ta.answers = map[string]string{taha.CAEvidencePath: evidenceOf(t, tt.chain, head, 2)}
			p.fetched = time.Time{}
			want := tt.wantChain
			if want == nil {
				want = tt.chain
			}
			got, err := p.currentChain(t.Context())
			if err != nil || !slices.EqualFunc(got.Entries, want, func(a, b cdschain.Entry) bool { return a.Hash() == b.Hash() }) {
				t.Fatalf("currentChain() = %d entries, %v; want %d", len(got.Entries), err, len(want))
			}
			evidence, err := p.currentEvidence(t.Context())
			var e published.CAEvidence
			if err != nil || json.Unmarshal(evidence, &e) != nil || e.IssuedAt != 2 {
				t.Errorf("currentEvidence() = %q, %v; want the evidence naming head %d", evidence, err, head)
			}
		})
	}
}

// alternatingTA answers each request from the next of its replicas in turn.
type alternatingTA struct {
	replicas []*fakeTA
	n        int
}

func (a *alternatingTA) Get(ctx context.Context, path string) (*http.Response, error) {
	a.n++
	return a.replicas[a.n%len(a.replicas)].Get(ctx, path)
}

// A refresh reads the chain again from its genesis at most once, so replicas
// on different chains answering in turn cannot spin it; the copy is kept.
func TestPublicationRestartsOncePerRefresh(t *testing.T) {
	t.Parallel()
	held := testChain(t, "lane", 6)
	p := newPublication(&fakeTA{chain: held})
	if _, err := p.currentChain(t.Context()); err != nil {
		t.Fatal(err)
	}
	ta := &alternatingTA{replicas: []*fakeTA{{chain: testChain(t, "lane-a", 3)}, {chain: testChain(t, "lane-b", 3)}}}
	p.src, p.fetched = ta, time.Time{}
	got, err := p.currentChain(t.Context())
	if err != nil || !slices.EqualFunc(got.Entries, held, func(a, b cdschain.Entry) bool { return a.Hash() == b.Hash() }) {
		t.Errorf("currentChain() = %d entries, %v; want the %d held", len(got.Entries), err, len(held))
	}
	if ta.n > 4 {
		t.Errorf("the refresh asked the Trust Authority %d times, want at most 4", ta.n)
	}
}

// A refresh of a chain that has not moved reads one empty page.
func TestPublicationRefreshOfAnUnchangedChain(t *testing.T) {
	t.Parallel()
	chain := testChain(t, "lane", 6)
	ta := &fakeTA{chain: chain, answers: map[string]string{taha.CAEvidencePath: evidenceOf(t, chain, 5, 1)}}
	p := newPublication(ta)
	if _, err := p.currentChain(t.Context()); err != nil {
		t.Fatal(err)
	}
	ta.set(chain, 0)
	p.fetched = time.Time{}
	if _, err := p.currentChain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := []string{taha.CAEvidencePath, taha.ChainPath + "?from=6"}; !slices.Equal(ta.asked, want) {
		t.Errorf("the Trust Authority was asked %v, want %v", ta.asked, want)
	}
}

// A refresh runs at most once per refreshAfter while the Trust Authority
// fails, but again on the next request when the client's request ended first.
func TestPublicationRefreshRate(t *testing.T) {
	t.Parallel()
	ta := &fakeTA{status: http.StatusInternalServerError}
	p := newPublication(ta)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.currentEvidence(ended); err == nil {
		t.Fatal("currentEvidence with the Trust Authority failing = nil error")
	}
	for range 3 {
		if _, err := p.currentChain(t.Context()); err == nil {
			t.Fatal("currentChain with the Trust Authority failing = nil error")
		}
	}
	if want := []string{taha.CAEvidencePath, taha.ChainPath + "?from=0"}; len(ta.asked) != 2*len(want) || !slices.Equal(ta.asked[2:], want) {
		t.Errorf("the Trust Authority was asked %v; want the ended request's refresh, then one refresh %v", ta.asked, want)
	}
}

// Without route publication neither the chain nor the mesh CA evidence is
// relayed.
func TestRelayPublishesTheChainOnlyWithTheRoutes(t *testing.T) {
	t.Parallel()
	chain := testChain(t, "lane", 2)
	ta := &fakeTA{chain: chain, answers: map[string]string{taha.CAEvidencePath: evidenceOf(t, chain, 1, 1)}}
	ts := relayServerPublishing(t, ta, false)
	if resp, _ := relayGet(t, ts.URL+logPath); resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET %s without route publication = %d, want 404", logPath, resp.StatusCode)
	}
	if resp, _ := relayGet(t, ts.URL+caEvidencePath); resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET %s without route publication = %d, want 404", caEvidencePath, resp.StatusCode)
	}
}

// Holding no copy, a router whose Trust Authority is no replica set, or serves
// nothing yet, tells it apart from one that failed.
func TestRelayStatuses(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

// evidenceOf is mesh CA evidence naming chain's genesis and the entry at head.
func evidenceOf(t *testing.T, chain []cdschain.Entry, head int, issuedAt int64) string {
	t.Helper()
	data, err := json.Marshal(published.CAEvidence{
		Cluster:  "lane",
		Genesis:  chain[0].Hash(),
		Head:     published.HeadRef{Seq: uint64(head), Hash: chain[head].Hash()},
		IssuedAt: issuedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The chain and the evidence are refreshed apart: a failed read of one keeps
// neither copy stale, and the evidence served always names a head the chain
// served holds.
func TestPublicationRefreshesEachDocument(t *testing.T) {
	chain := testChain(t, "lane", 5)
	// taState is the Trust Authority's chain length, the head its evidence
	// names and the path that fails.
	type taState struct {
		chain, head int
		failing     string
	}
	tests := []struct {
		name          string
		before, after taState
		failStatus    int
		// wantLog is how many entries the log serves; wantIssuedAt is
		// which refresh's evidence is served, 1 or 2.
		wantLog            int
		wantLogStatus      int
		wantIssuedAt       int64
		wantEvidenceStatus int
	}{
		{
			name:         "evidence_down_chain_grows",
			before:       taState{chain: 3, head: 2},
			after:        taState{chain: 5, head: 4, failing: taha.CAEvidencePath},
			failStatus:   http.StatusServiceUnavailable,
			wantLog:      5,
			wantIssuedAt: 1,
		},
		{
			name:               "evidence_down_from_the_start",
			before:             taState{chain: 3, failing: taha.CAEvidencePath},
			after:              taState{chain: 5, failing: taha.CAEvidencePath},
			failStatus:         http.StatusServiceUnavailable,
			wantLog:            5,
			wantEvidenceStatus: http.StatusServiceUnavailable,
		},
		{
			name:         "chain_down_head_held",
			before:       taState{chain: 3, head: 2},
			after:        taState{chain: 3, head: 2, failing: taha.ChainPath},
			failStatus:   http.StatusInternalServerError,
			wantLog:      3,
			wantIssuedAt: 2,
		},
		{
			name:         "chain_down_head_ahead",
			before:       taState{chain: 3, head: 2},
			after:        taState{chain: 5, head: 4, failing: taha.ChainPath},
			failStatus:   http.StatusInternalServerError,
			wantLog:      3,
			wantIssuedAt: 1,
		},
		{
			name:         "chain_behind_the_evidence",
			before:       taState{chain: 3, head: 2},
			after:        taState{chain: 3, head: 4},
			wantLog:      3,
			wantIssuedAt: 1,
		},
		{
			name:               "chain_behind_the_evidence_from_the_start",
			before:             taState{chain: 3, head: 4},
			after:              taState{chain: 3, head: 4},
			wantLog:            3,
			wantEvidenceStatus: http.StatusBadGateway,
		},
		{
			name:               "chain_down_from_the_start",
			before:             taState{chain: 3, failing: taha.ChainPath},
			after:              taState{chain: 3, head: 2, failing: taha.ChainPath},
			failStatus:         http.StatusInternalServerError,
			wantLogStatus:      http.StatusBadGateway,
			wantEvidenceStatus: http.StatusBadGateway,
		},
		{
			name:               "chain_no_replica_set_from_the_start",
			before:             taState{chain: 3, failing: taha.ChainPath},
			after:              taState{chain: 3, head: 2, failing: taha.ChainPath},
			failStatus:         http.StatusNotFound,
			wantLogStatus:      http.StatusNotFound,
			wantEvidenceStatus: http.StatusNotFound,
		},
		{
			name:               "chain_serves_nothing_from_the_start",
			before:             taState{chain: 3, failing: taha.ChainPath},
			after:              taState{chain: 3, head: 2, failing: taha.ChainPath},
			failStatus:         http.StatusServiceUnavailable,
			wantLogStatus:      http.StatusServiceUnavailable,
			wantEvidenceStatus: http.StatusServiceUnavailable,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ta := &fakeTA{}
			set := func(s taState, issuedAt int64) {
				ta.mu.Lock()
				defer ta.mu.Unlock()
				ta.chain = chain[:s.chain]
				ta.answers = map[string]string{taha.CAEvidencePath: evidenceOf(t, chain, s.head, issuedAt)}
				ta.failing = map[string]int{s.failing: tt.failStatus}
			}
			srv := NewServer(Config{Routes: testRouter{State: routing.NewState(routing.StateConfig{MeshCAs: noMeshCAs})}, Bindings: NewBindings(), Log: ta, PublishRoutes: true})
			h := srv.Handler()
			var retryAfter string
			get := func(path string) (int, string) {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				retryAfter = rec.Header().Get("Retry-After")
				return rec.Code, rec.Body.String()
			}
			set(tt.before, 1)
			get(caEvidencePath)
			set(tt.after, 2)
			srv.published.fetched = time.Time{}

			code, body := get(logPath)
			var page taha.Chain
			switch {
			case tt.wantLogStatus != 0 && code != tt.wantLogStatus:
				t.Errorf("GET %s = %d %q, want %d", logPath, code, body, tt.wantLogStatus)
			case tt.wantLogStatus == 0 && (json.Unmarshal([]byte(body), &page) != nil || code != http.StatusOK || len(page.Entries) != tt.wantLog):
				t.Errorf("GET %s = %d, %d entries; want 200, %d", logPath, code, len(page.Entries), tt.wantLog)
			}
			code, body = get(caEvidencePath)
			if tt.wantEvidenceStatus != 0 {
				if code != tt.wantEvidenceStatus {
					t.Errorf("GET %s = %d %q, want %d", caEvidencePath, code, body, tt.wantEvidenceStatus)
				}
				if code == http.StatusServiceUnavailable && retryAfter != "5" {
					t.Errorf("GET %s = 503 with Retry-After %q, want 5", caEvidencePath, retryAfter)
				}
				return
			}
			var e published.CAEvidence
			if err := json.Unmarshal([]byte(body), &e); err != nil || code != http.StatusOK || e.IssuedAt != tt.wantIssuedAt {
				t.Fatalf("GET %s = %d %q; want 200, the evidence of refresh %d", caEvidencePath, code, body, tt.wantIssuedAt)
			}
			if e.Head.Seq >= uint64(tt.wantLog) || chain[e.Head.Seq].Hash() != e.Head.Hash {
				t.Errorf("served evidence names head %d, the served chain holds %d entries", e.Head.Seq, tt.wantLog)
			}
		})
	}
}

// readerLimit is the most c8s verify reads of one published document
// (maxPolicyBytes in internal/cmds/verify).
const readerLimit = 16 << 20

// fillerChain is n signed entries, each following the one before, whose
// payload is a JSON string of size bytes.
func fillerChain(t *testing.T, n, size int) []cdschain.Entry {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	filler, _ := json.Marshal(string(bytes.Repeat([]byte("a"), size)))
	var chain []cdschain.Entry
	for i := range n {
		body := cdschain.Body{Cluster: "lane", Seq: uint64(i), Type: cdschain.TypeRoutes, Payload: filler}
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

// Every page of the published chain fits what c8s verify reads, holds at
// least one entry until the chain ends, and the pages hold the whole chain.
func TestLogPagesFitTheReader(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		entries int
		size    int
		// wantFirst is how many entries the first page holds.
		wantFirst int
	}{
		{
			name:      "small_entries",
			entries:   40,
			size:      10,
			wantFirst: 32,
		},
		{
			// Each entry encodes to just under cdschain.MaxEntryBytes.
			name:      "largest_entries",
			entries:   12,
			size:      cdschain.MaxEntryBytes*3/4 - 512,
			wantFirst: 2,
		},
		{
			// Each body is cdschain.MaxEntryBytes before base64, past what a
			// replica takes: the relay checks no size.
			name:      "oversized_entries",
			entries:   3,
			size:      cdschain.MaxEntryBytes,
			wantFirst: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain := fillerChain(t, tt.entries, tt.size)
			ts := relayServer(t, &fakeTA{chain: chain, answers: map[string]string{taha.CAEvidencePath: `{}`}})
			var all []cdschain.Entry
			for {
				resp, body := relayGet(t, ts.URL+logPath+"?from="+strconv.Itoa(len(all)))
				var page taha.Chain
				if err := json.Unmarshal([]byte(body), &page); resp.StatusCode != http.StatusOK || err != nil {
					t.Fatalf("GET %s?from=%d = %d, %v", logPath, len(all), resp.StatusCode, err)
				}
				if len(body) > readerLimit {
					t.Errorf("GET %s?from=%d = %d bytes, %d entries; want at most %d bytes", logPath, len(all), len(body), len(page.Entries), readerLimit)
				}
				if len(all) == 0 && len(page.Entries) != tt.wantFirst {
					t.Errorf("GET %s?from=0 = %d entries, want %d", logPath, len(page.Entries), tt.wantFirst)
				}
				if len(page.Entries) == 0 {
					break
				}
				all = append(all, page.Entries...)
			}
			if !slices.EqualFunc(all, chain, func(a, b cdschain.Entry) bool { return a.Hash() == b.Hash() }) {
				t.Errorf("the pages hold %d entries, want the chain's %d", len(all), len(chain))
			}
		})
	}
}

// The largest page the cap lets through encodes under readerLimit: the cap
// counts each body base64-encoded, and a signature is base64 too, so what is
// left is each entry's JSON framing and the head.
func TestLogPageCapFitsTheReader(t *testing.T) {
	t.Parallel()
	sig := strings.Repeat("A", 96)
	// bodyFor is the body length whose base64 form and sig take n bytes.
	bodyFor := func(n int) int { return (n - len(sig)) / 4 * 3 }
	tests := []struct {
		name     string
		entries  int
		body     int
		wantPage int
	}{
		{
			name:     "full_page_at_the_cap",
			entries:  logPage + 1,
			body:     bodyFor(maxLogPageBytes / logPage),
			wantPage: logPage,
		},
		{
			name:     "entries_of_the_largest_encoded_size",
			entries:  logPage,
			body:     bodyFor(cdschain.MaxEntryBytes),
			wantPage: maxLogPageBytes / cdschain.MaxEntryBytes,
		},
		{
			name:     "one_entry_over_the_cap",
			entries:  2,
			body:     2 * cdschain.MaxEntryBytes,
			wantPage: 1,
		},
	}
	head := cdschain.Head{V: cdschain.Version, Cluster: strings.Repeat("c", 255), Seq: math.MaxUint64, Hash: cdschain.Hash{1}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries := make([]cdschain.Entry, tt.entries)
			for i := range entries {
				entries[i] = cdschain.Entry{Body: make([]byte, tt.body), Sig: sig}
			}
			page := logPageFrom(entries, 0)
			data, err := json.Marshal(taha.Chain{Entries: page, Head: head})
			if err != nil {
				t.Fatal(err)
			}
			if len(page) != tt.wantPage || len(data) > readerLimit {
				t.Errorf("logPageFrom(%d entries of %d bytes, 0) = %d entries, %d bytes encoded; want %d entries, at most %d bytes", tt.entries, tt.body, len(page), len(data), tt.wantPage, readerLimit)
			}
		})
	}
}

func padWithTrailingSpaces(t *testing.T, body string, size int) string {
	t.Helper()
	if len(body) > size {
		t.Fatalf("body %d bytes already exceeds target size %d", len(body), size)
	}
	return body + strings.Repeat(" ", size-len(body))
}

func newLimitedRelayServer(ta *fakeTA, limit int64) *Server {
	srv := NewServer(Config{
		Routes:        testRouter{State: routing.NewState(routing.StateConfig{MeshCAs: noMeshCAs})},
		Bindings:      NewBindings(),
		Log:           ta,
		PublishRoutes: true,
	})
	srv.published.maxBytes = limit
	return srv
}

func expirePublicationCache(p *publication) {
	p.mu.Lock()
	p.fetched = time.Time{}
	p.mu.Unlock()
}

func TestPublicationRejectsOversizedResponse(t *testing.T) {
	t.Parallel()
	chain := testChain(t, "lane", 2)
	const headIdx = 1
	evidenceV1 := evidenceOf(t, chain, headIdx, 1)
	evidenceV2 := evidenceOf(t, chain, headIdx, 2)
	const limit = 4096

	t.Run("default_limit", func(t *testing.T) {
		p := newPublication(&fakeTA{})
		if p.maxBytes != maxPublishedBytes {
			t.Fatalf("default maxBytes = %d, want %d", p.maxBytes, maxPublishedBytes)
		}
	})

	t.Run("get_exact_and_oversized", func(t *testing.T) {
		ta := &fakeTA{answers: map[string]string{
			taha.CAEvidencePath: padWithTrailingSpaces(t, evidenceV1, limit),
		}}
		p := newPublication(ta)
		p.maxBytes = limit

		got, err := p.get(t.Context(), taha.CAEvidencePath)
		if err != nil || len(got) != limit {
			t.Fatalf("exact limit: got %d bytes, %v; want %d bytes, nil", len(got), err, limit)
		}

		ta.answers[taha.CAEvidencePath] = padWithTrailingSpaces(t, evidenceV1, limit+1)
		got, err = p.get(t.Context(), taha.CAEvidencePath)
		if got != nil || !errors.Is(err, readutil.ErrTooLarge) {
			t.Fatalf("oversized response: got %d bytes, %v; want nil, %v", len(got), err, readutil.ErrTooLarge)
		}
	})

	t.Run("oversized_evidence_fails_closed_without_prior_copy", func(t *testing.T) {
		ta := &fakeTA{
			chain:   chain,
			answers: map[string]string{taha.CAEvidencePath: padWithTrailingSpaces(t, evidenceV1, limit+1)},
		}
		rec := httptest.NewRecorder()
		newLimitedRelayServer(ta, limit).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, caEvidencePath, nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("GET %s with oversized upstream = %d, want 502", caEvidencePath, rec.Code)
		}
	})

	t.Run("oversized_chain_fails_closed_without_prior_copy", func(t *testing.T) {
		head := cdschain.Head{Seq: 1, Hash: chain[1].Hash()}
		pageJSON, err := json.Marshal(taha.Chain{Entries: chain, Head: head})
		if err != nil {
			t.Fatal(err)
		}
		endJSON, err := json.Marshal(taha.Chain{Head: head})
		if err != nil {
			t.Fatal(err)
		}
		exactTA := &fakeTA{answers: map[string]string{
			taha.CAEvidencePath:        evidenceV1,
			taha.ChainPath + "?from=0": padWithTrailingSpaces(t, string(pageJSON), limit),
			taha.ChainPath + "?from=2": string(endJSON),
		}}
		rec := httptest.NewRecorder()
		newLimitedRelayServer(exactTA, limit).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, logPath, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s at exact limit = %d, want 200", logPath, rec.Code)
		}

		oversizedTA := &fakeTA{answers: map[string]string{
			taha.CAEvidencePath:        evidenceV1,
			taha.ChainPath + "?from=0": padWithTrailingSpaces(t, string(pageJSON), limit+1),
			taha.ChainPath + "?from=2": string(endJSON),
		}}
		rec = httptest.NewRecorder()
		newLimitedRelayServer(oversizedTA, limit).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, logPath, nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("GET %s with oversized upstream = %d, want 502", logPath, rec.Code)
		}
	})

	t.Run("oversized_refresh_keeps_prior_copy", func(t *testing.T) {
		ta := &fakeTA{
			chain:   chain,
			answers: map[string]string{taha.CAEvidencePath: padWithTrailingSpaces(t, evidenceV1, limit)},
		}
		srv := newLimitedRelayServer(ta, limit)
		h := srv.Handler()

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, caEvidencePath, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("initial GET %s = %d, want 200", caEvidencePath, rec.Code)
		}
		askedBefore := len(ta.asked)

		ta.answers[taha.CAEvidencePath] = padWithTrailingSpaces(t, evidenceV2, limit+1)
		expirePublicationCache(srv.published)

		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, caEvidencePath, nil))
		if len(ta.asked) <= askedBefore {
			t.Fatalf("second GET did not refresh from upstream: asked = %v", ta.asked)
		}
		var got published.CAEvidence
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.IssuedAt != 1 {
			t.Fatalf("after oversized refresh: GET %s = %d %q; want 200 with prior IssuedAt 1", caEvidencePath, rec.Code, rec.Body.String())
		}
	})
}
