package taattest

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// samples gathers collectors and returns every sample by its series, as
// name{label="value",...}.
func samples(t *testing.T, collectors ...prometheus.Collector) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(collectors...)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]float64)
	for _, family := range families {
		for _, m := range family.GetMetric() {
			labels := make([]string, 0, len(m.GetLabel()))
			for _, l := range m.GetLabel() {
				labels = append(labels, fmt.Sprintf("%s=%q", l.GetName(), l.GetValue()))
			}
			out[family.GetName()+"{"+strings.Join(labels, ",")+"}"] = m.GetCounter().GetValue() + m.GetGauge().GetValue()
		}
	}
	return out
}

func refusalSeries(path, reason string) string {
	return fmt.Sprintf("ta_attest_tunnel_refusals_total{path=%q,reason=%q}", path, reason)
}

func inFlightSeries(path string) string {
	return fmt.Sprintf("ta_attest_tunnel_requests_in_flight{path=%q}", path)
}

// refusalsCounted is every refusal series of srv that is not zero.
func refusalsCounted(t *testing.T, srv *Server) map[string]float64 {
	t.Helper()
	counted := make(map[string]float64)
	for series, v := range samples(t, srv.metrics) {
		if strings.HasPrefix(series, "ta_attest_tunnel_refusals_total{") && v != 0 {
			counted[series] = v
		}
	}
	return counted
}

// TestTunnelRefusalsAreCounted: each refusal increments its path and reason,
// once, and no other series.
func TestTunnelRefusalsAreCounted(t *testing.T) {
	refusedClients := func(s *Server) { s.clientLimiter = newLimiter(1, 0, clientBuckets) }
	refusedSessions := func(s *Server) { s.sessionLimiter = newLimiter(1, 0, sessionBuckets) }
	// direct serves one tunnel request on a server holding liveSession.
	direct := func(router Router, session string, w http.ResponseWriter, body io.Reader, length int64) func(t *testing.T) *Server {
		return func(t *testing.T) *Server {
			srv := newTunnelServer(t, router)
			if session == "key" {
				session = srv.routerKey.id
			}
			req := tunnelRequest(session, body)
			req.ContentLength = length
			srv.handleTunnel(w, req)
			return srv
		}
	}
	unapplied := testRouter{State: routing.NewState(routing.StateConfig{MeshCAs: noMeshCAs}), backendFunc: echoBackend}
	tests := []struct {
		name    string
		refuse  func(t *testing.T) *Server
		path    string
		reason  string
		decapOK float64
		decapNo float64
	}{
		{
			name: "client rate on a session",
			refuse: func(t *testing.T) *Server {
				srv, ts, _ := newTestServerWith(t, refusedClients)
				postTunnelBody(t, ts.URL, "unknown", []byte("record")).Body.Close()
				return srv
			},
			path: "session", reason: "client_rate",
		},
		{
			name: "client rate on the router key",
			refuse: func(t *testing.T) *Server {
				srv, ts, _ := newTestServerWith(t, refusedClients)
				postTunnelBody(t, ts.URL, srv.routerKey.id, []byte("record")).Body.Close()
				return srv
			},
			path: "router_key", reason: "client_rate",
		},
		{
			name: "client rate on another replica's session",
			refuse: func(t *testing.T) *Server {
				srv, ts, _ := newTestServerWith(t, func(s *Server) {
					refusedClients(s)
					s.peers = &peerSet{}
				})
				raw := make([]byte, overenc.SessionIDBytes)
				for i := range srv.tag {
					raw[i] = ^srv.tag[i]
				}
				postTunnelBody(t, ts.URL, base64.RawURLEncoding.EncodeToString(raw), []byte("record")).Body.Close()
				return srv
			},
			path: "relay", reason: "client_rate",
		},
		{
			name: "unknown session",
			refuse: func(t *testing.T) *Server {
				srv, ts, _ := newTestServerWith(t, func(*Server) {})
				postTunnelBody(t, ts.URL, "unknown", []byte("record")).Body.Close()
				return srv
			},
			path: "session", reason: "unknown_session",
		},
		{
			name:   "record over the cap",
			refuse: direct(&budgetRouter{}, liveSession, httptest.NewRecorder(), strings.NewReader("record"), tunnelBodyLimit+1),
			path:   "session", reason: "record_too_large",
		},
		{
			name:   "budget spent on a session",
			refuse: direct(&budgetRouter{full: true}, liveSession, httptest.NewRecorder(), strings.NewReader("record"), 6),
			path:   "session", reason: "budget",
		},
		{
			name: "budget spent on the router key",
			refuse: func(t *testing.T) *Server {
				return direct(&budgetRouter{testRouter: testRoutes(t), full: true}, "key", httptest.NewRecorder(), strings.NewReader("record"), 6)(t)
			},
			path: "router_key", reason: "budget",
		},
		{
			name:   "no routes for the router key",
			refuse: direct(unapplied, "key", httptest.NewRecorder(), strings.NewReader("record"), 6),
			path:   "router_key", reason: "routes_unavailable",
		},
		{
			name:   "record unread",
			refuse: direct(&budgetRouter{}, liveSession, deadlineRecorder{httptest.NewRecorder()}, iotest.ErrReader(errors.New("connection reset")), -1),
			path:   "session", reason: "record_unread",
		},
		{
			name:   "connection without deadlines",
			refuse: direct(&budgetRouter{}, liveSession, httptest.NewRecorder(), strings.NewReader("record"), 6),
			path:   "session", reason: "internal",
		},
		{
			name: "session record does not authenticate",
			refuse: func(t *testing.T) *Server {
				srv, ts, _ := newTestServerWith(t, func(*Server) {})
				_, id := establishSession(t, ts.URL, testNonce(t))
				postTunnelBody(t, ts.URL, id, []byte("does not authenticate")).Body.Close()
				return srv
			},
			path: "session", reason: "decrypt_failed",
		},
		{
			name: "key record does not decapsulate",
			refuse: func(t *testing.T) *Server {
				srv, ts, _ := newTestServerWith(t, func(*Server) {})
				postTunnelBody(t, ts.URL, srv.routerKey.id, make([]byte, overenc.XWingCTBytes+64)).Body.Close()
				return srv
			},
			path: "router_key", reason: "decrypt_failed", decapNo: 1,
		},
		{
			name: "session rate",
			refuse: func(t *testing.T) *Server {
				srv, ts, _ := newTestServerWith(t, refusedSessions)
				h, id := establishSession(t, ts.URL, testNonce(t))
				postSealedTunnel(t, ts.URL, h, id, types.TunnelRequest{Method: "GET", Path: "/"}).Body.Close()
				return srv
			},
			path: "session", reason: "session_rate",
		},
		{
			name: "replayed",
			refuse: func(t *testing.T) *Server {
				srv, ts, _ := newTestServerWith(t, func(*Server) {})
				h, id := establishSession(t, ts.URL, testNonce(t))
				sealed := sealTunnelRequest(t, h, types.TunnelRequest{Method: "GET", Path: "/"})
				for range 2 {
					sendSealed(t, ts.URL, id, sealed)
				}
				return srv
			},
			path: "session", reason: "request_replayed",
		},
		{
			name: "relayed without its client",
			refuse: func(t *testing.T) *Server {
				srv := newTunnelServer(t, &budgetRouter{})
				srv.handleRelayedTunnel(httptest.NewRecorder(), tunnelRequest(liveSession, strings.NewReader("record")))
				return srv
			},
			path: "session", reason: "relay_no_client",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := tc.refuse(t)
			want := map[string]float64{refusalSeries(tc.path, tc.reason): 1}
			if got := refusalsCounted(t, srv); !maps.Equal(got, want) {
				t.Errorf("refusals counted = %v, want %v", got, want)
			}
			got := samples(t, srv.metrics)
			if ok, failed := got[`ta_attest_router_key_decapsulations_total{result="ok"}`], got[`ta_attest_router_key_decapsulations_total{result="failed"}`]; ok != tc.decapOK || failed != tc.decapNo {
				t.Errorf("decapsulations ok, failed = %v, %v, want %v, %v", ok, failed, tc.decapOK, tc.decapNo)
			}
		})
	}
}

// TestSealedRefusal: every refusal sealed after a request authenticates has
// its own reason.
func TestSealedRefusal(t *testing.T) {
	tests := []struct {
		name    string
		refusal types.TunnelRefusal
		want    refusal
	}{
		{"session gone", *acceptRefusal(errSessionGone, 0), refusedUnknownSession},
		{"replayed", *acceptRefusal(overenc.ErrRequestReplayed, 0), refusedReplayed},
		{"expired", *acceptRefusal(overenc.ErrRequestExpired, 0), refusedExpired},
		{"clock skew", *acceptRefusal(overenc.ErrClockSkew, 0), refusedClockSkew},
		{"window full", *acceptRefusal(overenc.ErrReplayWindowFull, 0), refusedReplayWindowFull},
		{"malformed", types.TunnelRefusal{Status: http.StatusBadRequest, Code: types.ErrorCodeChannelError}, refusedMalformed},
		{"route digest changed", types.TunnelRefusal{Status: http.StatusServiceUnavailable, Code: types.ErrorCodeRouteDigestChanged}, refusedBindingChanged},
		{"router digest changed", types.TunnelRefusal{Status: http.StatusServiceUnavailable, Code: types.ErrorCodeRouterDigestChanged}, refusedBindingChanged},
	}
	for _, tc := range tests {
		if got := sealedRefusal(tc.refusal); got != tc.want {
			t.Errorf("sealedRefusal(%s) = %s, want %s", tc.name, refusalNames[got], refusalNames[tc.want])
		}
	}
}

// awaitSample waits for series to read want.
func awaitSample(t *testing.T, series string, want float64, collectors ...prometheus.Collector) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := samples(t, collectors...)[series]
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s = %v, want %v", series, got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestTunnelInFlightReturnsToZero: a request is in flight, holding budget,
// until it ends, whether it succeeds, fails or its client leaves mid-stream.
func TestTunnelInFlightReturnsToZero(t *testing.T) {
	rs := newRoutedServer(t)
	rs.apply(t, 1, time.Hour)
	collectors := append([]prometheus.Collector{rs.srv.metrics}, budgetCollectors(rs.proxy)...)
	const reserved = "ta_attest_tunnel_budget_reserved_bytes{}"
	route := rs.state.Current().Signed.Digest()

	t.Run("success", func(t *testing.T) {
		h, id := establishSession(t, rs.ts.URL, testNonce(t))
		if reply, refusal := sendSealed(t, rs.ts.URL, id, sealTunnelRequest(t, h, appGet(nil))); refusal != nil || reply.Status != http.StatusOK {
			t.Fatalf("session request = %d, refusal %v, want 200", reply.Status, refusal)
		}
		<-rs.lastHost
		awaitSample(t, inFlightSeries("session"), 0, collectors...)
		awaitSample(t, reserved, 0, collectors...)
	})

	t.Run("failure", func(t *testing.T) {
		_, id := establishSession(t, rs.ts.URL, testNonce(t))
		postTunnelBody(t, rs.ts.URL, id, []byte("does not authenticate")).Body.Close()
		awaitSample(t, inFlightSeries("session"), 0, collectors...)
		awaitSample(t, reserved, 0, collectors...)
	})

	t.Run("client abort", func(t *testing.T) {
		record := fetchKeyRecord(t, rs.ts.URL)
		stream := keyGet(route, stampDigest)
		stream.Path = "/forever"
		sealed := sealKey(t, record, stream)
		resp := postTunnelBody(t, rs.ts.URL, record.id, sealed.Body)
		_, body, err := sealed.OpenResponse(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(body, make([]byte, len("data: tick\n\n"))); err != nil {
			t.Fatal(err)
		}
		got := samples(t, collectors...)
		if got[inFlightSeries("router_key")] != 1 || got[reserved] == 0 {
			t.Fatalf("mid-stream in flight = %v, reserved = %v, want 1 and some", got[inFlightSeries("router_key")], got[reserved])
		}
		if got[`ta_attest_router_key_decapsulations_total{result="ok"}`] != 1 {
			t.Fatalf("decapsulations ok = %v, want 1", got[`ta_attest_router_key_decapsulations_total{result="ok"}`])
		}
		resp.Body.Close()
		<-rs.foreverEnded
		awaitSample(t, inFlightSeries("router_key"), 0, collectors...)
		awaitSample(t, reserved, 0, collectors...)
	})
}

// TestTunnelMetricsSeriesAreFixed pins every series the tunnel's metrics
// carry, after traffic on both paths: each label value is one of a fixed set,
// so none can name anything a request carries.
func TestTunnelMetricsSeriesAreFixed(t *testing.T) {
	rs := newRoutedServer(t)
	rs.apply(t, 1, time.Hour)
	h, id := establishSession(t, rs.ts.URL, testNonce(t))
	if reply, refusal := sendSealed(t, rs.ts.URL, id, sealTunnelRequest(t, h, appGet(nil))); refusal != nil || reply.Status != http.StatusOK {
		t.Fatalf("session request = %d, refusal %v, want 200", reply.Status, refusal)
	}
	<-rs.lastHost
	record := fetchKeyRecord(t, rs.ts.URL)
	if reply, refusal := sendSealed(t, rs.ts.URL, record.id, sealKey(t, record, keyGet(rs.state.Current().Signed.Digest(), stampDigest))); refusal != nil || reply.Status != http.StatusOK {
		t.Fatalf("key request = %d, refusal %v, want 200", reply.Status, refusal)
	}
	<-rs.lastHost
	postTunnelBody(t, rs.ts.URL, "unknown", []byte("record")).Body.Close()

	paths := []string{"session", "router_key", "relay"}
	reasons := []string{
		"client_rate", "session_rate", "budget", "record_too_large", "record_unread",
		"decrypt_failed", "malformed_request", "unknown_session", "routes_unavailable",
		"binding_unavailable", "request_replayed", "request_expired", "clock_skew", "replay_window_full",
		"binding_changed", "owner_unknown", "owner_unreachable", "relay_failed",
		"relay_no_client", "internal",
	}
	var want []string
	for _, path := range paths {
		want = append(want, inFlightSeries(path))
		for _, reason := range reasons {
			want = append(want, refusalSeries(path, reason))
		}
	}
	for _, path := range []string{"session", "router_key"} {
		want = append(want,
			fmt.Sprintf("ta_attest_tunnel_replay_ids{path=%q}", path),
			fmt.Sprintf("ta_attest_tunnel_replay_ids_capacity{path=%q}", path))
	}
	want = append(want,
		`ta_attest_router_key_decapsulations_total{result="ok"}`,
		`ta_attest_router_key_decapsulations_total{result="failed"}`,
		"ta_attest_tunnel_budget_reserved_bytes{}",
		"ta_attest_tunnel_budget_bytes{}")
	slices.Sort(want)

	got := samples(t, append([]prometheus.Collector{rs.srv.metrics}, budgetCollectors(rs.proxy)...)...)
	if series := slices.Sorted(maps.Keys(got)); !slices.Equal(series, want) {
		t.Errorf("series = %v\nwant %v", series, want)
	}
	for series, want := range map[string]float64{
		`ta_attest_tunnel_replay_ids{path="session"}`:             1,
		`ta_attest_tunnel_replay_ids{path="router_key"}`:          1,
		`ta_attest_tunnel_replay_ids_capacity{path="session"}`:    maxReplayIDsTotal,
		`ta_attest_tunnel_replay_ids_capacity{path="router_key"}`: float64(keyReplayWindowIDs(defaultClientRate, defaultClientBurst)),
		"ta_attest_tunnel_budget_bytes{}":                         routing.DefaultTunnelBudget,
	} {
		if got[series] != want {
			t.Errorf("%s = %v, want %v", series, got[series], want)
		}
	}
}
