package taattest

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// tunnelPath is how this replica serves a tunnel request: on a session, on
// its router key, or by relaying it to the replica that owns its session or
// key.
type tunnelPath int

const (
	pathSession tunnelPath = iota
	pathRouterKey
	pathRelay
	pathCount
)

var pathNames = [pathCount]string{"session", "router_key", "relay"}

// refusal is why the tunnel refused a request. Each names a fixed condition,
// never anything the request carries.
type refusal int

const (
	refusedClientRate refusal = iota
	refusedSessionRate
	refusedBudget
	refusedRecordTooLarge
	refusedRecordUnread
	refusedDecrypt
	refusedMalformed
	refusedUnknownSession
	refusedRoutesUnavailable
	refusedBindingUnavailable
	refusedReplayed
	refusedExpired
	refusedClockSkew
	refusedReplayWindowFull
	refusedBindingChanged
	refusedOwnerUnknown
	refusedOwnerUnreachable
	refusedRelayFailed
	refusedRelayNoClient
	refusedInternal
	refusalCount
)

var refusalNames = [refusalCount]string{
	"client_rate",
	"session_rate",
	"budget",
	"record_too_large",
	"record_unread",
	"decrypt_failed",
	"malformed_request",
	"unknown_session",
	"routes_unavailable",
	"binding_unavailable",
	"request_replayed",
	"request_expired",
	"clock_skew",
	"replay_window_full",
	"binding_changed",
	"owner_unknown",
	"owner_unreachable",
	"relay_failed",
	"relay_no_client",
	"internal",
}

// tunnelMetrics counts tunnel traffic against the limits it meets. Its only
// labels are the fixed names above, so no series derives from a request. Every
// child is resolved at construction: the request path pays one atomic add.
type tunnelMetrics struct {
	inFlight       [pathCount]prometheus.Gauge
	refusals       [pathCount][refusalCount]prometheus.Counter
	decapsulations struct{ ok, failed prometheus.Counter }
	collectors     []prometheus.Collector
}

func newTunnelMetrics(s *Server) *tunnelMetrics {
	inFlight := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ta_attest_tunnel_requests_in_flight",
		Help: "Tunnel requests this replica is serving, by path.",
	}, []string{"path"})
	refusals := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ta_attest_tunnel_refusals_total",
		Help: "Tunnel requests refused, by path and reason.",
	}, []string{"path", "reason"})
	decapsulations := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ta_attest_router_key_decapsulations_total",
		Help: "Router key requests decapsulated and opened, by result.",
	}, []string{"result"})
	capacity := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "ta_attest_tunnel_replay_ids_capacity",
		Help: "Request IDs the replay windows may remember: the session pool, and the router key's window.",
	}, []string{"path"})
	capacity.WithLabelValues(pathNames[pathSession]).Set(maxReplayIDsTotal)
	capacity.WithLabelValues(pathNames[pathRouterKey]).Set(float64(keyReplayWindowIDs(s.cfg.ClientRate, s.cfg.ClientBurst)))

	replayIDs := func(path tunnelPath, read func() int) prometheus.Collector {
		return prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "ta_attest_tunnel_replay_ids",
			Help:        "Request IDs the replay windows remember: every session's together, and the router key's.",
			ConstLabels: prometheus.Labels{"path": pathNames[path]},
		}, func() float64 { return float64(read()) })
	}
	m := &tunnelMetrics{collectors: []prometheus.Collector{
		inFlight, refusals, decapsulations, capacity,
		replayIDs(pathSession, s.sessionReplayIDs),
		replayIDs(pathRouterKey, s.routerKey.replayIDs),
	}}
	for p := range pathCount {
		m.inFlight[p] = inFlight.WithLabelValues(pathNames[p])
		for r := range refusalCount {
			m.refusals[p][r] = refusals.WithLabelValues(pathNames[p], refusalNames[r])
		}
	}
	m.decapsulations.ok = decapsulations.WithLabelValues("ok")
	m.decapsulations.failed = decapsulations.WithLabelValues("failed")
	return m
}

// Describe implements prometheus.Collector.
func (m *tunnelMetrics) Describe(ch chan<- *prometheus.Desc) {
	for _, c := range m.collectors {
		c.Describe(ch)
	}
}

// Collect implements prometheus.Collector.
func (m *tunnelMetrics) Collect(ch chan<- prometheus.Metric) {
	for _, c := range m.collectors {
		c.Collect(ch)
	}
}

// serving counts a request on path in flight until the returned func runs.
func (m *tunnelMetrics) serving(path tunnelPath) func() {
	m.inFlight[path].Inc()
	return m.inFlight[path].Dec
}

func (m *tunnelMetrics) refuse(path tunnelPath, why refusal) {
	m.refusals[path][why].Inc()
}

func (m *tunnelMetrics) decapsulated(err error) {
	if err != nil {
		m.decapsulations.failed.Inc()
		return
	}
	m.decapsulations.ok.Inc()
}

// sealedRefusal is why a refusal sealed after the request authenticated was
// given. acceptRefusal and forwardTunnelRequest are its only sources.
func sealedRefusal(r types.TunnelRefusal) refusal {
	switch {
	case r.Status == http.StatusUnauthorized:
		return refusedUnknownSession
	case r.Code == types.ErrorCodeChannelError:
		return refusedMalformed
	case r.Code == types.ErrorCodeRequestReplayed:
		return refusedReplayed
	case r.Code == types.ErrorCodeRequestExpired:
		return refusedExpired
	case r.Code == types.ErrorCodeClockSkew:
		return refusedClockSkew
	case r.Code == types.ErrorCodeTunnelBusy:
		return refusedReplayWindowFull
	default: // routing.BindingChangedError's codes
		return refusedBindingChanged
	}
}

// pathOf is the path a request naming id takes on this replica, as far as is
// known before its session is looked up. It compares against the key's
// immutable ID, so it takes no lock.
func (s *Server) pathOf(id string) tunnelPath {
	if id == s.routerKey.id {
		return pathRouterKey
	}
	return pathSession
}

// frontDoorPathOf is pathOf on the front door, which relays an ID another
// replica issued.
func (s *Server) frontDoorPathOf(id string) tunnelPath {
	if path := s.pathOf(id); path != pathSession {
		return path
	}
	if _, relayed := s.ownerTag(id); relayed {
		return pathRelay
	}
	return pathSession
}

// sessionReplayIDs is how many request IDs every session's window remembers.
func (s *Server) sessionReplayIDs() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replayIDs
}

// replayIDs is how many request IDs the key's window remembers.
func (k *routerKey) replayIDs() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.replay.Len()
}

// budgetCollectors export proxy's tunnel budget: its size, and what the
// tunnel requests in flight reserve of it.
func budgetCollectors(proxy *routing.Proxy) []prometheus.Collector {
	return []prometheus.Collector{
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "ta_attest_tunnel_budget_reserved_bytes",
			Help: "Bytes of the tunnel budget the tunnel requests in flight reserve.",
		}, func() float64 {
			reserved, _ := proxy.TunnelBudget()
			return float64(reserved)
		}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "ta_attest_tunnel_budget_bytes",
			Help: "Bytes the tunnel requests in flight may reserve.",
		}, func() float64 {
			_, total := proxy.TunnelBudget()
			return float64(total)
		}),
	}
}
