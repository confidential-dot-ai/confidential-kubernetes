package routing

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// portPublishingPod is a Ready pod publishing doc and, for each application
// port, the address the annotation claims it is reachable on.
func portPublishingPod(t testing.TB, doc []byte, published map[uint16]string) *corev1.Pod {
	t.Helper()
	var endpoints []podEndpoint
	for appPort, addr := range published {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			t.Fatal(err)
		}
		endpoints = append(endpoints, podEndpoint{Name: workloadclaims.PodCVMAppEndpointPrefix + strconv.Itoa(int(appPort)), Host: host, Port: n})
	}
	annotation, err := json.Marshal(endpoints)
	if err != nil {
		t.Fatal(err)
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "a", Namespace: "agents", CreationTimestamp: metav1.NewTime(time.Now()),
			Annotations: map[string]string{
				workloadclaims.AnnotationClientDocument:  base64.StdEncoding.EncodeToString(doc),
				workloadclaims.AnnotationPodCVMEndpoints: string(annotation),
			},
		},
		Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
	}
}

// The port a signed pattern names is part of the route. One agent pod serves
// two application ports behind the same leaf, so the workload name and agent
// label cannot tell them apart, and the annotation that maps a port to an
// address is the control plane's to write. A request for the signed port must
// not reach the pod's other port.
//
// app8080 and app9090 stand for the two ports of one pod, each listener
// proving the port it serves.
func TestPatternRouteReachesOnlyTheSignedPort(t *testing.T) {
	doc := []byte("agent one")
	h := sha256.Sum256(doc)
	const suffix9090 = "admin.example"

	tests := []struct {
		name     string
		patterns []routes.Pattern
		// warm is a host requested first, so its connection is pooled.
		warm string
	}{
		{
			name:     "fresh dial",
			patterns: []routes.Pattern{{HostSuffix: agentSuffix, Workload: "opencode", Port: 8080}},
		},
		{
			name: "connection pooled for the other port",
			patterns: []routes.Pattern{
				{HostSuffix: agentSuffix, Workload: "opencode", Port: 8080},
				{HostSuffix: suffix9090, Workload: "opencode", Port: 9090},
			},
			warm: labelOf(doc) + "." + suffix9090,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			leaf := issueAgentLeaf(t, f.mesh, "opencode", testDigest, h[:])
			app8080 := startAgentBackend(t, "app-8080", leaf, 8080)
			app9090 := startAgentBackend(t, "app-9090", leaf, 9090)
			f.apply(t, manifestSpec{revision: 1, patterns: tc.patterns})
			host := labelOf(doc) + "." + agentSuffix

			f.agents.Update(portPublishingPod(t, doc, map[uint16]string{8080: app8080.addr(), 9090: app9090.addr()}))
			if w := f.getHost(host, "/"); w.Code != http.StatusOK || w.Body.String() != "app-8080" {
				t.Fatalf("GET port 8080 under the honest annotation = %d %q, want 200 from app-8080", w.Code, w.Body.String())
			}

			// The control plane republishes app-8080 at the 9090 listener.
			f.agents.Update(portPublishingPod(t, doc, map[uint16]string{8080: app9090.addr(), 9090: app9090.addr()}))
			var want int64
			if tc.warm != "" {
				if w := f.getHost(tc.warm, "/"); w.Code != http.StatusOK || w.Body.String() != "app-9090" {
					t.Fatalf("GET port 9090 on its own route = %d %q, want 200 from app-9090", w.Code, w.Body.String())
				}
				want = 1
			}
			w := f.getHost(host, "/")
			if w.Code != http.StatusBadGateway {
				t.Errorf("GET port 8080 with app-8080 published at the 9090 listener = %d %q, want 502", w.Code, w.Body.String())
			}
			if got := app9090.hits.Load(); got != want {
				t.Errorf("the 9090 listener served %d requests, want %d: the signed route names port 8080", got, want)
			}
		})
	}
}

// A pattern route reaches only a backend that proves the signed port: a mesh
// backend that predates the port protocol is refused like one proving another
// port.
func TestPatternRouteRefusesABackendThatDoesNotProveThePort(t *testing.T) {
	doc := []byte("agent one")
	h := sha256.Sum256(doc)
	tests := []struct {
		name  string
		start func(t *testing.T, leaf tls.Certificate) *testBackend
	}{
		{
			name: "plain mesh backend",
			start: func(t *testing.T, leaf tls.Certificate) *testBackend {
				return startBackend(t, "plain", leaf)
			},
		},
		{
			name: "backend proving another port",
			start: func(t *testing.T, leaf tls.Certificate) *testBackend {
				return startAgentBackend(t, "other-port", leaf, 9090)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			backend := tc.start(t, issueAgentLeaf(t, f.mesh, "opencode", testDigest, h[:]))
			f.apply(t, manifestSpec{revision: 1, patterns: []routes.Pattern{{HostSuffix: agentSuffix, Workload: "opencode", Port: 8080}}})
			f.agents.Update(portPublishingPod(t, doc, map[uint16]string{8080: backend.addr()}))

			if w := f.getHost(labelOf(doc)+"."+agentSuffix, "/"); w.Code != http.StatusBadGateway {
				t.Errorf("GET port 8080 from %s = %d %q, want 502", backend.name, w.Code, w.Body.String())
			}
			if got := backend.hits.Load(); got != 0 {
				t.Errorf("%s served %d requests, want 0", backend.name, got)
			}
		})
	}
}

// A dial for a pattern backend fails in the handshake when the peer does not
// prove the port, and before any connection when the backend names no port.
func TestPatternDialRequiresThePort(t *testing.T) {
	doc := []byte("agent one")
	h := sha256.Sum256(doc)
	selectsNoALPN := func(c *tls.Config) { c.NextProtos = []string{} }
	tests := []struct {
		name      string
		proves    uint16              // the port the backend proves, 0 for a plain mesh backend
		editPlain []func(*tls.Config) // edits a plain backend's TLS config
		agentPort uint16
		wantErr   error
		wantStage string
	}{
		{name: "plain mesh backend", agentPort: 8080, wantErr: errBackendHandshake, wantStage: "handshake"},
		{name: "backend selecting no ALPN", editPlain: []func(*tls.Config){selectsNoALPN}, agentPort: 8080, wantErr: errBackendHandshake, wantStage: "handshake"},
		{name: "backend proving another port", proves: 9090, agentPort: 8080, wantErr: errBackendHandshake, wantStage: "handshake"},
		{name: "agent backend with no port", agentPort: 0, wantErr: errAgentPortMissing},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			leaf := issueAgentLeaf(t, f.mesh, "opencode", testDigest, h[:])
			backend := startBackend(t, "plain", leaf, tc.editPlain...)
			if tc.proves != 0 {
				backend = startAgentBackend(t, "agent", leaf, tc.proves)
			}
			b := routes.Backend{Address: backend.addr(), Workload: "opencode", AgentLabel: labelOf(doc), AgentPort: tc.agentPort}
			conn, err := f.transports.For(b).DialTLSContext(t.Context(), "tcp", b.Address)
			if err == nil {
				conn.Close()
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("dial(%s, agent port %d) = %v, want %v", tc.name, tc.agentPort, err, tc.wantErr)
			}
			if tc.wantStage == "" {
				return
			}
			if got := failureStage(t.Context(), err); got != tc.wantStage {
				t.Errorf("failureStage(%v) = %q, want %q", err, got, tc.wantStage)
			}
		})
	}
}

// Two patterns for one agent with different ports get one pool each, even
// when the annotation publishes both ports at one address: the connection
// pooled for one port never carries the other's request.
func TestPatternPortsOnOneAddressGetDistinctPools(t *testing.T) {
	doc := []byte("agent one")
	h := sha256.Sum256(doc)
	const suffix9090 = "admin.example"
	f := newFixture(t)
	app8080 := startAgentBackend(t, "app-8080", issueAgentLeaf(t, f.mesh, "opencode", testDigest, h[:]), 8080)
	f.apply(t, manifestSpec{revision: 1, patterns: []routes.Pattern{
		{HostSuffix: agentSuffix, Workload: "opencode", Port: 8080},
		{HostSuffix: suffix9090, Workload: "opencode", Port: 9090},
	}})
	f.agents.Update(portPublishingPod(t, doc, map[uint16]string{8080: app8080.addr(), 9090: app8080.addr()}))

	b8080 := routes.Backend{Address: app8080.addr(), Workload: "opencode", AgentLabel: labelOf(doc), AgentPort: 8080}
	b9090 := b8080
	b9090.AgentPort = 9090
	if f.transports.For(b8080) == f.transports.For(b9090) {
		t.Fatalf("ports 8080 and 9090 at %s share a pool", b8080.Address)
	}
	if w := f.getHost(labelOf(doc)+"."+agentSuffix, "/"); w.Code != http.StatusOK || w.Body.String() != "app-8080" {
		t.Fatalf("GET port 8080 = %d %q, want 200 from app-8080", w.Code, w.Body.String())
	}
	if w := f.getHost(labelOf(doc)+"."+suffix9090, "/"); w.Code != http.StatusBadGateway {
		t.Errorf("GET port 9090 at the 8080 listener = %d %q, want 502", w.Code, w.Body.String())
	}
	if got := app8080.hits.Load(); got != 1 {
		t.Errorf("app-8080 served %d requests, want 1", got)
	}
}
