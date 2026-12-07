package taattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// replicaTA serves a chain at /ha/chain as a replica does, up to 32 entries a
// page under the replica's head and null entries past it, and mesh CA
// evidence.
type replicaTA struct {
	cluster string
	entries []cdschain.Entry
}

func (f *replicaTA) Get(_ context.Context, path string) (*http.Response, error) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	switch req.URL.Path {
	case taha.ChainPath:
		from, err := strconv.ParseUint(req.URL.Query().Get("from"), 10, 64)
		if err != nil {
			return nil, err
		}
		page := f.entries[min(from, uint64(len(f.entries))):min(from+32, uint64(len(f.entries)))]
		if len(page) == 0 {
			page = nil
		}
		last := f.entries[len(f.entries)-1]
		head := cdschain.Head{V: cdschain.Version, Cluster: f.cluster, Seq: uint64(len(f.entries) - 1), Hash: last.Hash()}
		_ = json.NewEncoder(rec).Encode(taha.Chain{Entries: page, Head: head})
	case taha.CAEvidencePath:
		_, _ = rec.WriteString(`{}`)
	default:
		rec.WriteHeader(http.StatusNotFound)
	}
	return rec.Result(), nil
}

// policyLogVectors are the golden policy log vectors' chain and the pin it
// verifies under.
func policyLogVectors(t *testing.T) (*replicaTA, cdschain.Pin) {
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
	ta := &replicaTA{cluster: v.Cluster}
	for _, raw := range v.Pages {
		page, err := cdschain.ParsePage([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		ta.entries = append(ta.entries, page.Entries...)
	}
	return ta, pin
}

// policyLogServer is a router relaying source with route publication off.
func policyLogServer(t *testing.T, source LogSource) *httptest.Server {
	t.Helper()
	srv := NewServer(Config{Routes: testRouter{State: routing.NewState(routing.StateConfig{MeshCAs: noMeshCAs})}, Bindings: NewBindings(), Log: source})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// The chain of a cluster with policy keys is public without route
// publication, and its relayed pages verify from the pin, page by page.
func TestLogRelayVerifiesFromPin(t *testing.T) {
	ta, pin := policyLogVectors(t)
	ts := policyLogServer(t, ta)
	v := cdschain.NewVerifier(pin)
	for range len(ta.entries) + 1 {
		resp, body := relayGet(t, fmt.Sprintf("%s%s?from=%d", ts.URL, logPath, v.Next()))
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s?from=%d = %d, Cache-Control %q, want 200 no-store: %s", logPath, v.Next(), resp.StatusCode, resp.Header.Get("Cache-Control"), body)
		}
		before := v.Next()
		if err := v.AddPage([]byte(body)); err != nil {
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

// signedChain is a chain whose genesis names policy keys when policyKeys,
// followed by n entries of about size bytes. The relay checks no signature.
func signedChain(t *testing.T, policyKeys bool, n, size int) *replicaTA {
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
	sign := func(body cdschain.Body) cdschain.Entry {
		e, err := cdschain.Sign(key, body)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	ta := &replicaTA{cluster: "lane", entries: []cdschain.Entry{sign(cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})}}
	filler, _ := json.Marshal(string(bytes.Repeat([]byte("a"), size)))
	for i := range n {
		ta.entries = append(ta.entries, sign(cdschain.Body{Cluster: "lane", Seq: uint64(i + 1), Prev: ta.entries[i].Hash(), Type: cdschain.TypeSecret, Payload: filler}))
	}
	return ta
}

// A page holds at most 32 entries and 4 MiB of them, and at least one entry
// when any is held.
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
			ta := signedChain(t, true, tt.entries, tt.size)
			resp, body := relayGet(t, fmt.Sprintf("%s%s?from=%d", policyLogServer(t, ta).URL, logPath, tt.from))
			page, err := cdschain.ParsePage([]byte(body))
			if resp.StatusCode != http.StatusOK || err != nil {
				t.Fatalf("GET %s = %d %v", logPath, resp.StatusCode, err)
			}
			if len(page.Entries) != tt.wantEntries || page.Cluster != "lane" {
				t.Errorf("GET %s?from=%d = %d entries, cluster %q; want %d, lane", logPath, tt.from, len(page.Entries), page.Cluster, tt.wantEntries)
			}
			if len(body) > maxLogPageBytes+64<<10 && tt.wantEntries > 1 {
				t.Errorf("page is %d bytes, over the cap", len(body))
			}
		})
	}
}

// The public page puts v and cluster beside a head of seq and hash, in that
// order, and answers past the head with an empty array where the replica
// answers null.
func TestLogRelayEnvelope(t *testing.T) {
	ta := signedChain(t, true, 1, 10)
	ts := policyLogServer(t, ta)
	head := `"head":{"seq":1,"hash":"` + ta.entries[1].Hash().String() + `"}`
	tests := []struct {
		name string
		from int
		want string
	}{
		{name: "entries", from: 1, want: `{"v":1,"cluster":"lane",` + head + `,"entries":[` + string(mustMarshal(t, ta.entries[1])) + `]}`},
		{name: "past_the_head", from: 2, want: `{"v":1,"cluster":"lane",` + head + `,"entries":[]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, body := relayGet(t, fmt.Sprintf("%s%s?from=%d", ts.URL, logPath, tt.from)); strings.TrimSpace(body) != tt.want {
				t.Errorf("GET %s?from=%d = %s, want %s", logPath, tt.from, body, tt.want)
			}
		})
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Without route publication a chain whose genesis names no policy keys stays
// unpublished, and with it, it is published as before.
func TestLogRelayWithoutPolicyKeys(t *testing.T) {
	ta := signedChain(t, false, 2, 10)
	for _, publish := range []bool{false, true} {
		ts := relayServerPublishing(t, &fakeTA{chain: ta.entries, answers: map[string]string{taha.CAEvidencePath: `{}`}}, publish)
		want := http.StatusNotFound
		if publish {
			want = http.StatusOK
		}
		if resp, _ := relayGet(t, ts.URL+logPath); resp.StatusCode != want {
			t.Errorf("GET %s, publishing routes %v = %d, want %d", logPath, publish, resp.StatusCode, want)
		}
	}
}

// Holding no copy, the log answers as the evidence does.
func TestPolicyRelayStatuses(t *testing.T) {
	for _, tt := range []struct{ upstream, want int }{
		{http.StatusNotFound, http.StatusNotFound},
		{http.StatusServiceUnavailable, http.StatusServiceUnavailable},
		{http.StatusInternalServerError, http.StatusBadGateway},
	} {
		resp, _ := relayGet(t, policyLogServer(t, &fakeTA{status: tt.upstream}).URL+logPath)
		if resp.StatusCode != tt.want {
			t.Errorf("upstream %d: GET %s = %d, want %d", tt.upstream, logPath, resp.StatusCode, tt.want)
		}
	}
}
