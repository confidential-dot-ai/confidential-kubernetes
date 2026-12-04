package taattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

// fakeTA serves a chain at /ha/chain as a replica does: up to 32 entries a
// page, entries before head.
type fakeTA struct {
	cluster  string
	entries  []cdschain.Entry
	status   int
	manifest *taha.Manifest
	evidence *taha.CAEvidence
	reads    int
}

func (f *fakeTA) Get(_ context.Context, path string) (*http.Response, error) {
	f.reads++
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	switch {
	case f.status != 0:
		rec.WriteHeader(f.status)
	case req.URL.Path == taha.ChainPath:
		from, err := strconv.ParseUint(req.URL.Query().Get("from"), 10, 64)
		if err != nil {
			return nil, err
		}
		end := min(uint64(len(f.entries)), from+32)
		var page []cdschain.Entry
		if from < end {
			page = f.entries[from:end]
		}
		last := f.entries[len(f.entries)-1]
		head := cdschain.Head{V: 1, Cluster: f.cluster, Seq: uint64(len(f.entries) - 1), Hash: last.Hash()}
		_ = json.NewEncoder(rec).Encode(taha.Chain{Entries: page, Head: head})
	case req.URL.Path == taha.ManifestPath && f.manifest != nil:
		_ = json.NewEncoder(rec).Encode(f.manifest)
	case req.URL.Path == taha.CAEvidencePath && f.evidence != nil:
		_ = json.NewEncoder(rec).Encode(f.evidence)
	default:
		rec.WriteHeader(http.StatusNotFound)
	}
	return rec.Result(), nil
}

// vectorChain is the chain of the policy log vectors.
func vectorChain(t *testing.T) (*fakeTA, cdschain.Pin) {
	t.Helper()
	data, err := os.ReadFile("../../../pkg/cdschain/testdata/policy_log_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cluster string   `json:"cluster"`
		Pin     string   `json:"pin"`
		Pages   []string `json:"pages"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	pin, err := cdschain.ParsePolicyPin(v.Pin)
	if err != nil {
		t.Fatal(err)
	}
	ta := &fakeTA{cluster: v.Cluster}
	for _, raw := range v.Pages {
		var page struct {
			Entries []cdschain.Entry `json:"entries"`
		}
		if err := json.Unmarshal([]byte(raw), &page); err != nil {
			t.Fatal(err)
		}
		ta.entries = append(ta.entries, page.Entries...)
	}
	return ta, pin
}

func logServer(t *testing.T, source LogSource) *httptest.Server {
	t.Helper()
	srv := NewServer(Config{Routes: testRouter{State: routing.NewState(routing.StateConfig{MeshCAs: noMeshCAs})}, Bindings: NewBindings(), Log: source})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func getLog(t *testing.T, url string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

// The relayed pages of a policy-key chain verify from the pin, page by page.
func TestLogRelayVerifiesFromPin(t *testing.T) {
	ta, pin := vectorChain(t)
	ts := logServer(t, ta)
	v := cdschain.NewVerifier(pin)
	for range len(ta.entries) + 1 {
		resp, body := getLog(t, fmt.Sprintf("%s%s?from=%d", ts.URL, logPath, v.Next()))
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s?from=%d = %d, Cache-Control %q, want 200 no-store: %s", logPath, v.Next(), resp.StatusCode, resp.Header.Get("Cache-Control"), body)
		}
		before := v.Next()
		if err := v.AddPage(body); err != nil {
			t.Fatalf("AddPage(from %d) = %v", before, err)
		}
		if v.Next() == before {
			break
		}
	}
	l, err := v.Log()
	if err != nil {
		t.Fatalf("Log() = %v", err)
	}
	if l.Head.Seq != uint64(len(ta.entries)-1) {
		t.Errorf("verified head %d, want %d", l.Head.Seq, len(ta.entries)-1)
	}
}

func signedEntry(t *testing.T, key *ecdsa.PrivateKey, body cdschain.Body) cdschain.Entry {
	t.Helper()
	e, err := cdschain.Sign(key, body)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// largeChain is a chain whose genesis names policy keys when policyKeys,
// followed by n entries of about size bytes. The relay checks shape only.
func largeChain(t *testing.T, policyKeys bool, n, size int) *fakeTA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	genesis := map[string]any{"endpoints": []string{"r0:8443"}}
	if policyKeys {
		genesis["policy_keys"] = "keys"
	}
	payload, _ := json.Marshal(genesis)
	ta := &fakeTA{cluster: "lane"}
	ta.entries = append(ta.entries, signedEntry(t, key, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload}))
	filler, _ := json.Marshal(string(bytes.Repeat([]byte("a"), size)))
	for i := range n {
		prev := ta.entries[i].Hash()
		ta.entries = append(ta.entries, signedEntry(t, key, cdschain.Body{Cluster: "lane", Seq: uint64(i + 1), Prev: prev, Type: cdschain.TypeSecret, Payload: filler}))
	}
	return ta
}

func TestLogRelayPages(t *testing.T) {
	tests := []struct {
		name        string
		entries     int
		size        int
		from        int
		wantEntries int
	}{
		{name: "at_most_32_entries", entries: 40, size: 10, wantEntries: 32},
		{name: "byte_cap_trims_whole_entries", entries: 4, size: 900 << 10, from: 1, wantEntries: 3},
		{name: "one_entry_over_the_cap_half", entries: 3, size: 1600 << 10, from: 1, wantEntries: 1},
		{name: "past_the_head", entries: 2, size: 10, from: 9, wantEntries: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ta := largeChain(t, true, tt.entries, tt.size)
			resp, body := getLog(t, fmt.Sprintf("%s%s?from=%d", logServer(t, ta).URL, logPath, tt.from))
			var page struct {
				V       int               `json:"v"`
				Cluster string            `json:"cluster"`
				Head    map[string]any    `json:"head"`
				Entries []json.RawMessage `json:"entries"`
			}
			if err := json.Unmarshal(body, &page); resp.StatusCode != http.StatusOK || err != nil {
				t.Fatalf("GET %s = %d %v", logPath, resp.StatusCode, err)
			}
			if len(page.Entries) != tt.wantEntries || page.Entries == nil || page.V != 1 || page.Cluster != "lane" {
				t.Errorf("GET %s?from=%d = v %d cluster %q, %d entries, want v 1 lane, %d", logPath, tt.from, page.V, page.Cluster, len(page.Entries), tt.wantEntries)
			}
			if len(body) > maxLogPageBytes+64<<10 && tt.wantEntries > 1 {
				t.Errorf("page is %d bytes, over the cap", len(body))
			}
		})
	}
}

// A chain whose genesis names no policy keys stays unpublished, as before
// the log existed.
// A chain without policy keys is published too: a client verifies it from
// the Trust Authority's evidence, not from a pin.
func TestLogRelayPublishesChainWithoutPolicyKeys(t *testing.T) {
	ts := logServer(t, largeChain(t, false, 2, 10))
	for _, from := range []int{0, 1} {
		resp, body := getLog(t, fmt.Sprintf("%s%s?from=%d", ts.URL, logPath, from))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s?from=%d without policy keys = %d, want 200", logPath, from, resp.StatusCode)
		}
		page, err := cdschain.ParsePage(body)
		if err != nil || len(page.Entries) == 0 {
			t.Fatalf("GET %s?from=%d = %d entries, %v; want a page from %d", logPath, from, len(page.Entries), err, from)
		}
	}
}

func TestLogRelayStatuses(t *testing.T) {
	tests := []struct {
		name     string
		upstream int
		path     string
		want     int
	}{
		{name: "log_no_chain", upstream: http.StatusNotFound, path: logPath, want: http.StatusNotFound},
		{name: "log_pending", upstream: http.StatusServiceUnavailable, path: logPath, want: http.StatusServiceUnavailable},
		{name: "log_broken", upstream: http.StatusInternalServerError, path: logPath, want: http.StatusBadGateway},
		{name: "manifest_none", upstream: http.StatusNotFound, path: manifestPath, want: http.StatusNotFound},
		{name: "bad_from", path: logPath + "?from=x", want: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ta := largeChain(t, true, 1, 10)
			ta.status = tt.upstream
			if resp, _ := getLog(t, logServer(t, ta).URL+tt.path); resp.StatusCode != tt.want {
				t.Errorf("GET %s with the Trust Authority answering %d = %d, want %d", tt.path, tt.upstream, resp.StatusCode, tt.want)
			}
		})
	}
	ts := logServer(t, nil)
	if resp, _ := getLog(t, ts.URL+logPath); resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET %s with no Trust Authority = %d, want 404", logPath, resp.StatusCode)
	}
}

func TestManifestRelay(t *testing.T) {
	ta := largeChain(t, true, 1, 10)
	ta.manifest = &taha.Manifest{V: 1, Seq: 1, Entry: ta.entries[1]}
	resp, body := getLog(t, logServer(t, ta).URL+manifestPath)
	var got taha.Manifest
	if err := cdschain.DecodeStrict(body, &got); resp.StatusCode != http.StatusOK || err != nil {
		t.Fatalf("GET %s = %d %v", manifestPath, resp.StatusCode, err)
	}
	if got.Seq != 1 || got.Entry.Hash() != ta.entries[1].Hash() || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("GET %s = seq %d entry %s, want 1 %s, no-store", manifestPath, got.Seq, got.Entry.Hash(), ta.entries[1].Hash())
	}
}

// The relay serves the replica's mesh CA evidence as it is, and refuses an
// answer that is not evidence.
func TestCAEvidenceRelay(t *testing.T) {
	ta := largeChain(t, false, 1, 10)
	ta.evidence = &taha.CAEvidence{Cluster: "lane", CAKey: "key", IssuedAt: 100, Evidence: []byte("quote")}
	resp, body := getLog(t, logServer(t, ta).URL+caEvidencePath)
	var got taha.CAEvidence
	if err := cdschain.DecodeStrict(body, &got); resp.StatusCode != http.StatusOK || err != nil {
		t.Fatalf("GET %s = %d %v", caEvidencePath, resp.StatusCode, err)
	}
	if got.CAKey != "key" || string(got.Evidence) != "quote" || got.IssuedAt != 100 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("GET %s = %+v, want the replica's evidence, no-store", caEvidencePath, got)
	}
	ta.evidence.Evidence = nil
	if resp, _ := getLog(t, logServer(t, ta).URL+caEvidencePath); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("GET %s of an answer without evidence = %d, want 502", caEvidencePath, resp.StatusCode)
	}
}

// A manifest route cannot shadow the relay.
func TestLogPathsAreReserved(t *testing.T) {
	m, err := routes.Parse([]byte(`{"schema":"c8s.routes/v1","revision":1,"notBefore":"2020-01-01T00:00:00Z","maxAgeSeconds":3600,"hosts":{"a.example":{"routes":[` +
		`{"path":"/.well-known/c8s/log","match":"exact","backend":{"address":"10.0.0.1:80","workload":"w"}},` +
		`{"path":"/.well-known/c8s/manifest","match":"prefix","backend":{"address":"10.0.0.1:80","workload":"w"}},` +
		`{"path":"/.well-known/c8s/ca-evidence","match":"exact","backend":{"address":"10.0.0.1:80","workload":"w"}}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	table := routes.Compile(m, defaultReservedPaths)
	for _, path := range []string{logPath, logPath + "?from=1", manifestPath, caEvidencePath} {
		req := httptest.NewRequest(http.MethodGet, "http://a.example"+path, nil)
		if _, _, ok := table.Select(req); ok {
			t.Errorf("a manifest route selects %s", path)
		}
	}
}
