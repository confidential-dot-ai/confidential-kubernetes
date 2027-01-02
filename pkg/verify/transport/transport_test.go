package transport

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
)

// transportVectorsSHA256 pins testdata/transport.json, a byte copy of test-vectors/transport.json in
// github.com/confidential-dot-ai/attestation-spec at 0c564755; copy the file and update this digest together.
const transportVectorsSHA256 = "1ecc9d899ddf4c8122deddf650d92bf23c9d6ce5c38136ab6fcd3707115146d4"

// runnableVectorCount counts the cases in testdata/transport.json without a precheck failure.
const runnableVectorCount = 8

// entryPointCases fail a live check before any fetch; the verifier entry point asserts they fetch nothing.
var entryPointCases = []string{"hardware-failed", "leaf-failed", "public_log-failed"}

type vectorCase struct {
	Name  string `json:"name"`
	Input struct {
		AllowedOrigins              []string    `json:"allowed_origins"`
		AmbientCredentialsAvailable bool        `json:"ambient_credentials_available"`
		BodyUTF8                    string      `json:"body_utf8"`
		Hops                        []vectorHop `json:"hops"`
		PrecheckFailure             *string     `json:"precheck_failure"`
		SHA256                      string      `json:"sha256"`
	} `json:"input"`
	Expected struct {
		Accepted           bool     `json:"accepted"`
		AmbientCredentials bool     `json:"ambient_credentials"`
		Requests           []string `json:"requests"`
	} `json:"expected"`
}

type vectorHop struct {
	IP  string `json:"ip"`
	URL string `json:"url"`
}

// vectorNetwork serves hops in order: it refuses an address as the dial guard does, redirects, then answers finalStatus or 200.
type vectorNetwork struct {
	hops           []vectorHop
	body           string
	finalStatus    int
	setsCookie     bool
	requests       []string
	sawCredentials bool
}

func (n *vectorNetwork) RoundTrip(req *http.Request) (*http.Response, error) {
	i := len(n.requests)
	if i >= len(n.hops) || req.URL.String() != n.hops[i].URL {
		n.requests = append(n.requests, "unexpected "+req.URL.String())
		return nil, errors.New("request is not the case's next hop")
	}
	if addr := netip.MustParseAddr(n.hops[i].IP); !isPublic(addr) {
		return nil, fmt.Errorf("destination %s is not a public address", addr)
	}
	n.requests = append(n.requests, req.Method+" "+req.URL.String())
	n.sawCredentials = n.sawCredentials || carriesCredentials(req)
	return n.response(req, i), nil
}

func (n *vectorNetwork) response(req *http.Request, hop int) *http.Response {
	status, header := cmp.Or(n.finalStatus, http.StatusOK), http.Header{}
	if hop+1 < len(n.hops) {
		status = http.StatusFound
		header.Set("Location", n.hops[hop+1].URL)
	}
	if n.setsCookie {
		header.Set("Set-Cookie", "session=ambient")
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(n.body)), Request: req}
}

func carriesCredentials(req *http.Request) bool {
	return req.URL.User != nil || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != ""
}

func publicHops(urls ...string) []vectorHop {
	hops := make([]vectorHop, 0, len(urls))
	for _, u := range urls {
		hops = append(hops, vectorHop{IP: publicAddr, URL: u})
	}
	return hops
}

// assertRejectedWithoutBody checks that a refused fetch returns no bytes and does not quote the served body.
func assertRejectedWithoutBody(t *testing.T, body []byte, err error, served string) {
	t.Helper()
	if err == nil {
		t.Fatal("fetch accepted the response")
	}
	if body != nil || (served != "" && strings.Contains(err.Error(), served)) {
		t.Error("rejection returns or names body bytes")
	}
}

func loadVectors(t *testing.T) []vectorCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/transport.json")
	if err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(raw); hex.EncodeToString(digest[:]) != transportVectorsSHA256 {
		t.Fatal("testdata/transport.json does not match its pinned SHA-256")
	}
	var file struct {
		Cases []vectorCase `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		t.Fatalf("decode testdata/transport.json: %v", err)
	}
	return file.Cases
}

func TestTransportVectors(t *testing.T) {
	ran, skipped := 0, 0
	for _, c := range loadVectors(t) {
		entryPoint := slices.Contains(entryPointCases, c.Name)
		if entryPoint != (c.Input.PrecheckFailure != nil) {
			t.Fatalf("case %s: in entryPointCases = %t, has a precheck failure = %t", c.Name, entryPoint, !entryPoint)
		}
		if entryPoint {
			skipped++
		} else {
			ran++
		}
		t.Run(c.Name, func(t *testing.T) {
			if entryPoint {
				t.Skip("the verifier entry point asserts no fetch after a failed live check")
			}
			runVector(t, c)
		})
	}
	if ran != runnableVectorCount || skipped != len(entryPointCases) {
		t.Fatalf("ran %d and skipped %d cases, want %d and %d: update the counts with the vector file", ran, skipped, runnableVectorCount, len(entryPointCases))
	}
}

func runVector(t *testing.T, c vectorCase) {
	network := &vectorNetwork{hops: c.Input.Hops, body: c.Input.BodyUTF8, setsCookie: c.Input.AmbientCredentialsAvailable}
	pin := vectorPin(t, c.Input.SHA256)
	body, err := newFetcher(network).FetchPinned(t.Context(), c.Input.Hops[0].URL, c.Input.AllowedOrigins, pin, 1<<16)
	if c.Expected.Accepted && (err != nil || string(body) != c.Input.BodyUTF8) {
		t.Fatalf("err = %v, want the served body", err)
	}
	if !c.Expected.Accepted {
		assertRejectedWithoutBody(t, body, err, c.Input.BodyUTF8)
	}
	if !slices.Equal(network.requests, c.Expected.Requests) {
		t.Errorf("made %d requests, want the %d in the trace", len(network.requests), len(c.Expected.Requests))
	}
	if network.sawCredentials != c.Expected.AmbientCredentials {
		t.Errorf("credentials sent = %t, want %t", network.sawCredentials, c.Expected.AmbientCredentials)
	}
}

func vectorPin(t *testing.T, tagged string) [sha256.Size]byte {
	t.Helper()
	var pin [sha256.Size]byte
	hexDigest, ok := strings.CutPrefix(tagged, "sha256:")
	if n, err := hex.Decode(pin[:], []byte(hexDigest)); !ok || err != nil || n != sha256.Size {
		t.Fatal("pin is not a tagged SHA-256")
	}
	return pin
}

func TestHopRules(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hops     []string
		requests int
		accepted bool
	}{
		{
			name: "first hop origin not allowed",
			hops: []string{"https://b.example/x"},
		},
		{
			name: "http first hop with its origin allowed",
			hops: []string{"http://a.example/x"},
		},
		{
			name:     "http redirect with its origin allowed",
			hops:     []string{"https://a.example/x", "http://a.example/y"},
			requests: 1,
		},
		{
			name:     "user info in a redirect",
			hops:     []string{"https://a.example/x", "https://u:p@a.example/y"},
			requests: 1,
		},
		{
			name:     "non-ASCII host lowercasing to an allowed one",
			hops:     []string{"https://a.example/x", "https://%E2%84%AA.example/y"},
			requests: 1,
		},
		{
			name:     "redirect to another port",
			hops:     []string{"https://a.example/x", "https://a.example:8443/y"},
			requests: 1,
		},
		{
			name:     "host case and port 443",
			hops:     []string{"https://A.EXAMPLE:443/x", "https://a.Example/y"},
			requests: 2,
			accepted: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			network := &vectorNetwork{hops: publicHops(tc.hops...), body: "artifact"}
			origins := []string{"https://a.example", "http://a.example", "https://k.example"}
			_, err := newFetcher(network).Fetch(t.Context(), tc.hops[0], origins, 1<<16)
			if (err == nil) != tc.accepted || len(network.requests) != tc.requests {
				t.Fatalf("err = %v after %d requests, want accepted = %t after %d", err, len(network.requests), tc.accepted, tc.requests)
			}
		})
	}
}

// redirectChain answers /a/first with a 302 to /b/next, /b/next with status and location, and other paths with 200.
type redirectChain struct {
	status    int
	location  string
	requested []string
}

func (r *redirectChain) RoundTrip(req *http.Request) (*http.Response, error) {
	r.requested = append(r.requested, req.URL.String())
	status, header := http.StatusOK, http.Header{}
	switch req.URL.Path {
	case "/a/first":
		status = http.StatusFound
		header.Set("Location", "/b/next")
	case "/b/next":
		status = r.status
		header.Set("Location", r.location)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader("artifact")), Request: req}, nil
}

func fetchThroughRedirectChain(t *testing.T, status int, location string) ([]string, error) {
	chain := &redirectChain{status: status, location: location}
	_, err := newFetcher(chain).Fetch(t.Context(), "https://a.example/a/first", []string{"https://a.example"}, 1<<16)
	return chain.requested, err
}

func TestFetchFollowsFetchRedirectStatuses(t *testing.T) {
	followed := map[int]bool{301: true, 302: true, 303: true, 307: true, 308: true}
	for status := 300; status <= 308; status++ {
		want := []string{"https://a.example/a/first", "https://a.example/b/next"}
		if followed[status] {
			want = append(want, "https://a.example/b/second")
		}
		requested, err := fetchThroughRedirectChain(t, status, "second")
		if (err == nil) != followed[status] || !slices.Equal(requested, want) {
			t.Errorf("status %d: err = %v after requests %q, want %q", status, err, requested, want)
		}
	}
	if requested, err := fetchThroughRedirectChain(t, http.StatusFound, ""); err == nil || len(requested) != 2 {
		t.Errorf("redirect without a Location: err = %v after %d requests, want a rejection after 2", err, len(requested))
	}
}

func TestFetchFinalResponse(t *testing.T) {
	hops := publicHops("https://a.example/x")
	for _, tc := range []struct {
		name               string
		body               string
		status             int
		accepted, tooLarge bool
	}{
		{
			name:     "body of exactly maxBytes",
			body:     "artifact",
			accepted: true,
		},
		{
			name:     "body over maxBytes",
			body:     "artifact!",
			tooLarge: true,
		},
		{
			name:   "not found",
			body:   "artifact",
			status: http.StatusNotFound,
		},
		{
			name:   "partial content",
			body:   "artifact",
			status: http.StatusPartialContent,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			network := &vectorNetwork{hops: hops, body: tc.body, finalStatus: tc.status}
			body, err := newFetcher(network).Fetch(t.Context(), hops[0].URL, []string{"https://a.example"}, 8)
			if tc.accepted {
				if err != nil || string(body) != tc.body {
					t.Fatalf("err = %v, want the served body", err)
				}
				return
			}
			assertRejectedWithoutBody(t, body, err, tc.body)
			if errors.Is(err, readutil.ErrTooLarge) != tc.tooLarge {
				t.Errorf("err = %v, want too large = %t", err, tc.tooLarge)
			}
		})
	}
}

// addrsByServer makes the dial guard check the given address in place of each test server's own.
func addrsByServer(addrs map[*httptest.Server]string) func(netip.AddrPort) netip.Addr {
	byPort := map[uint16]netip.Addr{}
	for server, addr := range addrs {
		port := netip.MustParseAddrPort(server.Listener.Addr().String()).Port()
		byPort[port] = netip.MustParseAddr(addr)
	}
	return func(dialed netip.AddrPort) netip.Addr { return byPort[dialed.Port()] }
}

func TestFetchThroughGuardedTransport(t *testing.T) {
	var releaseHits, artifactHits atomic.Int32
	artifact := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		artifactHits.Add(1)
		io.WriteString(w, "artifact")
	}))
	defer artifact.Close()
	release := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		releaseHits.Add(1)
		http.Redirect(w, r, artifact.URL+"/asset", http.StatusFound)
	}))
	defer release.Close()
	artifactPin := sha256.Sum256([]byte("artifact"))
	for _, tc := range []struct {
		name               string
		artifactAddr       string
		pin                [sha256.Size]byte
		accepted, mismatch bool
		artifactRequests   int32
	}{
		{
			name:             "redirect chain",
			artifactAddr:     "192.0.2.2",
			pin:              artifactPin,
			accepted:         true,
			artifactRequests: 1,
		},
		{
			name:             "digest mismatch",
			artifactAddr:     "192.0.2.2",
			pin:              sha256.Sum256([]byte("other")),
			mismatch:         true,
			artifactRequests: 1,
		},
		{
			name:         "private address after a redirect",
			artifactAddr: "10.0.0.2",
			pin:          artifactPin,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			releaseHits.Store(0)
			artifactHits.Store(0)
			addrs := addrsByServer(map[*httptest.Server]string{release: publicAddr, artifact: tc.artifactAddr})
			transport := trustServers(guardedTransport(addrs), release, artifact)
			origins := []string{release.URL, artifact.URL}
			_, err := newFetcher(transport).FetchPinned(t.Context(), release.URL+"/release", origins, tc.pin, 1<<16)
			if (err == nil) != tc.accepted || errors.Is(err, ErrDigestMismatch) != tc.mismatch {
				t.Fatalf("err = %v, want accepted = %t and digest mismatch = %t", err, tc.accepted, tc.mismatch)
			}
			if releaseHits.Load() != 1 || artifactHits.Load() != tc.artifactRequests {
				t.Fatalf("requests = %d and %d, want 1 and %d", releaseHits.Load(), artifactHits.Load(), tc.artifactRequests)
			}
		})
	}
}

func TestFetchStopsAtCallerDeadline(t *testing.T) {
	var flushed atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "part")
		w.(http.Flusher).Flush()
		flushed.Store(true)
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	fetcher := newFetcher(trustServers(guardedTransport(fixedAddr(publicAddr)), server))
	body, err := fetcher.Fetch(ctx, server.URL, []string{server.URL}, 1<<16)
	if !flushed.Load() || body != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("err = %v after %s, want the caller's deadline during the body read", err, time.Since(start))
	}
}
