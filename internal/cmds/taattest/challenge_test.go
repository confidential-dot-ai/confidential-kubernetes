package taattest

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const (
	testToken      = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"
	testThumbprint = "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ"
	testKeyAuth    = testToken + "." + testThumbprint
)

// answerChallenges gives s an acme sidecar that holds held, by token, and
// reaches the other replicas' relay listeners through dial.
func answerChallenges(t *testing.T, s *Server, held map[string]string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) {
	t.Helper()
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer, ok := held[strings.TrimPrefix(r.URL.Path, challengePath)]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(sidecar.Close)
	at, err := url.Parse(sidecar.URL)
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.Relay.ChallengePort, err = strconv.Atoi(at.Port()); err != nil {
		t.Fatal(err)
	}
	s.challengeRelay = relayClient(dial)
	s.challenges = make(chan struct{}, maxChallenges)
}

func getChallenge(t *testing.T, base, token string) (int, string) {
	t.Helper()
	resp, err := http.Get(base + challengePath + token)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// TestChallengeOfAnotherReplica: a replica answers the challenge that one of
// the others holds, beside peers that hold none or are gone, and passes on
// nothing but a key authorization of the token asked for.
func TestChallengeOfAnotherReplica(t *testing.T) {
	tests := []struct {
		name, held, token, want string
	}{
		{name: "held", held: testKeyAuth, token: testToken, want: testKeyAuth},
		{name: "held by none", held: testKeyAuth, token: "another-token"},
		{name: "no key authorization", held: "<html>hello</html>", token: testToken},
		{name: "another token's", held: "x" + testKeyAuth, token: testToken},
		{name: "more than one", held: testKeyAuth + "\n", token: testToken},
		{name: "not a token", held: testKeyAuth, token: "a.b"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := newRelayNet()
			asked := newTunedReplica(t, n, "203.0.113.1", noBackend(t), func(s *Server) { answerChallenges(t, s, nil, n.dial) })
			newTunedReplica(t, n, "203.0.113.2", noBackend(t), func(s *Server) {
				answerChallenges(t, s, map[string]string{testToken: tc.held}, n.dial)
			})
			newTunedReplica(t, n, "203.0.113.3", noBackend(t), func(s *Server) { answerChallenges(t, s, nil, n.dial) })
			gone := newReplica(t, n, "203.0.113.4", noBackend(t))
			gone.relay.Close()

			status, body := getChallenge(t, asked.public.URL, tc.token)
			if tc.want == "" {
				if status != http.StatusNotFound {
					t.Fatalf("challenge = %d %q, want 404", status, body)
				}
				return
			}
			if status != http.StatusOK || body != tc.want {
				t.Fatalf("challenge = %d %q, want 200 %q", status, body, tc.want)
			}
		})
	}
}

// TestChallengeAcrossReleases: the new pod of a roll to another release has
// another workload name, and gets its certificate through the old one.
func TestChallengeAcrossReleases(t *testing.T) {
	mesh := newTestMeshCA(t)
	n := newRelayNet()
	replicaOf := func(addr, workload string, ca *issuer.CA, held map[string]string) *replica {
		leaf := namedLeaf(t, ca, workload)
		identity, _ := publishedMeshIdentity(t, leaf, ca)
		dial := routing.MemberDialer(identity.Credential)
		r := newTunedReplica(t, n, addr, noBackend(t), func(s *Server) {
			answerChallenges(t, s, held, func(ctx context.Context, network, addr string) (net.Conn, error) {
				listener, err := n.listenerAt(addr)
				if err != nil {
					return nil, err
				}
				return dial(ctx, network, listener)
			})
		})
		n.serveMesh(t, r, leaf)
		return r
	}
	held := map[string]string{testToken: testKeyAuth}
	before := replicaOf("203.0.113.1", "c8s-router-1", mesh, nil)
	replicaOf("203.0.113.2", "c8s-router-2", newTestMeshCA(t), held)
	if status, body := getChallenge(t, before.public.URL, testToken); status != http.StatusNotFound {
		t.Fatalf("challenge held outside the mesh = %d %q, want 404", status, body)
	}
	replicaOf("203.0.113.3", "c8s-router-2", mesh, held)
	if status, body := getChallenge(t, before.public.URL, testToken); status != http.StatusOK || body != testKeyAuth {
		t.Fatalf("challenge held by the next release = %d %q, want 200 %q", status, body, testKeyAuth)
	}
}

// TestChallengesAreBounded: past maxChallenges at once a replica asks nobody.
func TestChallengesAreBounded(t *testing.T) {
	n := newRelayNet()
	r := newTunedReplica(t, n, "203.0.113.1", noBackend(t), func(s *Server) { answerChallenges(t, s, nil, n.dial) })
	for range maxChallenges {
		r.srv.challenges <- struct{}{}
	}
	r.awaitRefresh(t)
	lookups := r.lookups.Load()
	if status, _ := getChallenge(t, r.public.URL, testToken); status != http.StatusServiceUnavailable {
		t.Fatalf("challenge past the bound = %d, want 503", status)
	}
	if got := r.lookups.Load(); got != lookups {
		t.Fatalf("a refused challenge looked peers up")
	}
	<-r.srv.challenges
	if status, _ := getChallenge(t, r.public.URL, testToken); status != http.StatusNotFound {
		t.Fatalf("challenge within the bound = %d, want 404", status)
	}
}

// TestChallengesNeedTheirPort: without --acme-challenge-port a replica asks
// nobody.
func TestChallengesNeedTheirPort(t *testing.T) {
	n := newRelayNet()
	r := newReplica(t, n, "203.0.113.1", noBackend(t))
	r.awaitRefresh(t)
	lookups := r.lookups.Load()
	if status, _ := getChallenge(t, r.public.URL, testToken); status != http.StatusNotFound {
		t.Fatalf("challenge without a challenge port = %d, want 404", status)
	}
	if got := r.lookups.Load(); got != lookups {
		t.Fatal("a replica without a challenge port looked peers up")
	}
}

// TestChallengesNeedACMEMode: in ta mode no sidecar holds a token, so a
// replica asks nobody.
func TestChallengesNeedACMEMode(t *testing.T) {
	n := newRelayNet()
	for mode, want := range map[types.FrontDoorMode]int32{types.FrontDoorModeTA: 0, types.FrontDoorModeACME: 1} {
		var lookups atomic.Int32
		s := NewServer(Config{
			Routes:        &relayRouter{testRouter: testRouter{State: testRoutes(t).State}},
			Evidence:      fixedEvidence{},
			FrontDoorMode: mode,
			Bindings:      NewBindings(),
			Relay: &RelayConfig{
				Peers:         relayPeers,
				Dial:          n.dial,
				DialMember:    n.dial,
				ChallengePort: 8402,
				Lookup: func(context.Context, string) ([]netip.Addr, error) {
					lookups.Add(1)
					return nil, nil
				},
			},
		})
		public := httptest.NewServer(s.Handler())
		defer public.Close()
		if status, _ := getChallenge(t, public.URL, testToken); status != http.StatusNotFound {
			t.Errorf("challenge in %s mode = %d, want 404", mode, status)
		}
		if got := lookups.Load(); got != want {
			t.Errorf("a challenge in %s mode looked peers up %d times, want %d", mode, got, want)
		}
	}
}

func TestValidChallengeToken(t *testing.T) {
	for token, want := range map[string]bool{
		testToken:                                true,
		"_-09azAZ":                               true,
		strings.Repeat("a", maxChallengeToken):   true,
		strings.Repeat("a", maxChallengeToken+1): false,
		"":                                       false,
		"a/b":                                    false,
		"a=":                                     false,
		"\na\n":                                  false,
	} {
		if got := validChallengeToken(token); got != want {
			t.Errorf("validChallengeToken(%q) = %t, want %t", token, got, want)
		}
	}
}
