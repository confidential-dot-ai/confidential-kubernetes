package routing

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

const agentSuffix = "agents.example"

// publishingPod is a Ready pod publishing doc as its client document and addr as
// the endpoint of application port 4096.
func publishingPod(t testing.TB, name string, doc []byte, addr string, created time.Time) *corev1.Pod {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(port)
	endpoints, err := json.Marshal([]podEndpoint{{Name: "pod-status", Host: host, Port: 1}, {Name: "app-4096", Host: host, Port: n}})
	if err != nil {
		t.Fatal(err)
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "agents", CreationTimestamp: metav1.NewTime(created),
			Annotations: map[string]string{
				workloadclaims.AnnotationClientDocument:  base64.StdEncoding.EncodeToString(doc),
				workloadclaims.AnnotationPodCVMEndpoints: string(endpoints),
			},
		},
		Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
	}
}

func labelOf(doc []byte) string {
	h := sha256.Sum256(doc)
	return armtls.AgentLabel(h[:])
}

func TestAgentIndexUpdates(t *testing.T) {
	x := NewAgentIndex()
	doc := []byte("agent one")
	label := labelOf(doc)
	now := time.Now()

	x.Update(publishingPod(t, "a", doc, "192.0.2.1:30001", now))
	if got, ok := x.Lookup(label, 4096); !ok || got != "192.0.2.1:30001" {
		t.Fatalf("Lookup = %q, %v; want the published endpoint", got, ok)
	}
	if _, ok := x.Lookup(label, 8080); ok {
		t.Error("a port the pod does not publish resolves")
	}
	if _, ok := x.Lookup(labelOf([]byte("other")), 4096); ok {
		t.Error("an unknown label resolves")
	}

	// A newer pod with the same document does not take over; the oldest wins
	// until it goes.
	x.Update(publishingPod(t, "b", doc, "192.0.2.2:30002", now.Add(time.Minute)))
	if got, _ := x.Lookup(label, 4096); got != "192.0.2.1:30001" {
		t.Fatalf("Lookup with two pods = %q, want the oldest", got)
	}
	x.Delete("agents/a")
	if got, _ := x.Lookup(label, 4096); got != "192.0.2.2:30002" {
		t.Fatalf("Lookup after the oldest went = %q, want the other pod", got)
	}

	// An update that moves the endpoint replaces it; one that stops being
	// Ready, or loses either annotation, drops the pod.
	x.Update(publishingPod(t, "b", doc, "192.0.2.3:30003", now))
	if got, _ := x.Lookup(label, 4096); got != "192.0.2.3:30003" {
		t.Fatalf("Lookup after a move = %q", got)
	}
	for name, edit := range map[string]func(*corev1.Pod){
		"not ready":    func(p *corev1.Pod) { p.Status.Conditions[0].Status = corev1.ConditionFalse },
		"terminating":  func(p *corev1.Pod) { p.DeletionTimestamp = &metav1.Time{Time: now} },
		"no document":  func(p *corev1.Pod) { delete(p.Annotations, workloadclaims.AnnotationClientDocument) },
		"bad document": func(p *corev1.Pod) { p.Annotations[workloadclaims.AnnotationClientDocument] = "not base64!" },
		"no endpoints": func(p *corev1.Pod) { delete(p.Annotations, workloadclaims.AnnotationPodCVMEndpoints) },
	} {
		pod := publishingPod(t, "b", doc, "192.0.2.3:30003", now)
		edit(pod)
		x.Update(pod)
		if got, ok := x.Lookup(label, 4096); ok {
			t.Errorf("%s: Lookup = %q, want none", name, got)
		}
		x.Update(publishingPod(t, "b", doc, "192.0.2.3:30003", now))
	}
}

func (f *fixture) getHost(host, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.Host = host
	w := httptest.NewRecorder()
	f.proxy.ServeHTTP(w, r)
	return w
}

// A pattern route reaches the agent its host names, and only a backend whose
// leaf carries the workload and that agent's client document digest: the
// address discovery reports is never trusted.
func TestPatternRouteReachesTheAgentItsHostNames(t *testing.T) {
	f := newFixture(t)
	doc, otherDoc := []byte("agent one"), []byte("agent two")
	h, otherH := sha256.Sum256(doc), sha256.Sum256(otherDoc)
	label := labelOf(doc)

	agent := startBackend(t, "agent", issueAgentLeaf(t, f.mesh, "opencode", testDigest, h[:]))
	impostor := startBackend(t, "impostor", issueAgentLeaf(t, f.mesh, "opencode", testDigest, otherH[:]))
	unnamed := startBackend(t, "unnamed", issueLeaf(t, f.mesh, "opencode"))
	wrongWorkload := startBackend(t, "wrong", issueAgentLeaf(t, f.mesh, "other", testDigest, h[:]))
	web := startBackend(t, "web", issueLeaf(t, f.mesh, "web"))
	f.apply(t, manifestSpec{
		revision: 1,
		hosts:    map[string][]route{testHost: {workloadRoute("/", "prefix", web.addr(), "web")}},
		patterns: []routes.Pattern{{HostSuffix: agentSuffix, Workload: "opencode", Port: 4096}},
	})
	host := label + "." + agentSuffix

	if got := f.getHost(host, "/").Code; got != http.StatusNotFound {
		t.Fatalf("GET before discovery knows the agent = %d, want 404", got)
	}

	f.agents.Update(publishingPod(t, "a", doc, agent.addr(), time.Now()))
	w := f.getHost(host, "/v1/x?y=1")
	if w.Code != http.StatusOK || w.Body.String() != "agent" {
		t.Fatalf("GET the agent = %d %q, want 200 from the agent", w.Code, w.Body.String())
	}
	if s := agent.seen(); s.requestURI != "/v1/x?y=1" || s.host != host {
		t.Fatalf("agent saw %q for host %q", s.requestURI, s.host)
	}

	for _, wrong := range []*testBackend{impostor, unnamed, wrongWorkload} {
		f.agents.Update(publishingPod(t, "a", doc, wrong.addr(), time.Now()))
		if got := f.getHost(host, "/").Code; got != http.StatusBadGateway {
			t.Errorf("GET with discovery pointing at %s = %d, want 502", wrong.name, got)
		}
		if n := wrong.hits.Load(); n != 0 {
			t.Errorf("%s served %d requests, want 0", wrong.name, n)
		}
	}

	if got := f.getHost(labelOf(otherDoc)+"."+agentSuffix, "/").Code; got != http.StatusNotFound {
		t.Errorf("GET an unknown label = %d, want 404", got)
	}
	if w := f.get("/"); w.Code != http.StatusOK || w.Body.String() != "web" {
		t.Errorf("GET the exact host = %d %q, want 200 from web", w.Code, w.Body.String())
	}
}

// Retain keeps an agent's pool only while a pattern gives it and discovery
// still reports it at that address.
func TestRetainDropsAgentPoolsDiscoveryNoLongerReports(t *testing.T) {
	f := newFixture(t)
	doc := []byte("agent one")
	b := routes.Backend{Address: "192.0.2.1:30001", Workload: "opencode", AgentLabel: labelOf(doc), AgentPort: 4096}
	m := &routes.Manifest{Patterns: []routes.Pattern{{HostSuffix: agentSuffix, Workload: "opencode", Port: 4096}}}
	f.agents.Update(publishingPod(t, "a", doc, b.Address, time.Now()))
	first := f.transports.For(b)
	f.transports.Retain(m)
	if f.transports.For(b) != first {
		t.Fatal("Retain dropped a pool discovery still reports")
	}
	f.agents.Update(publishingPod(t, "a", doc, "192.0.2.9:30009", time.Now()))
	f.transports.Retain(m)
	if f.transports.For(b) == first {
		t.Fatal("Retain kept a pool for an address discovery no longer reports")
	}
	second := f.transports.For(b)
	f.agents.Update(publishingPod(t, "a", doc, b.Address, time.Now()))
	f.transports.Retain(&routes.Manifest{})
	if f.transports.For(b) == second {
		t.Fatal("Retain kept an agent pool no pattern gives")
	}
}

// publishingMultiPortPod builds a Ready pod publishing doc on every port -> addr entry.
func publishingMultiPortPod(t testing.TB, name string, doc []byte, ports map[uint16]string, created time.Time) *corev1.Pod {
	t.Helper()
	var list []podEndpoint
	for appPort, addr := range ports {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, podEndpoint{Name: fmt.Sprintf("%s%d", workloadclaims.PodCVMAppEndpointPrefix, appPort), Host: host, Port: n})
	}
	endpoints, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "agents", CreationTimestamp: metav1.NewTime(created),
			Annotations: map[string]string{
				workloadclaims.AnnotationClientDocument:  base64.StdEncoding.EncodeToString(doc),
				workloadclaims.AnnotationPodCVMEndpoints: string(endpoints),
			},
		},
		Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
	}
}

func TestAgentIndexLabelChangeClearsOldLabel(t *testing.T) {
	x := NewAgentIndex()
	doc1, doc2 := []byte("agent one"), []byte("agent two")
	label1, label2 := labelOf(doc1), labelOf(doc2)
	now := time.Now()

	x.Update(publishingPod(t, "a", doc1, "192.0.2.1:30001", now))
	x.Update(publishingPod(t, "a", doc2, "192.0.2.1:30001", now))

	if got, ok := x.Lookup(label1, 4096); ok {
		t.Fatalf("old label still resolved to %q after pod switched label", got)
	}
	if _, leaked := x.resolved.Load(label1); leaked {
		t.Fatal("old label remained in resolved map")
	}
	if got, ok := x.Lookup(label2, 4096); !ok || got != "192.0.2.1:30001" {
		t.Fatalf("new label Lookup = (%q, %v), want 192.0.2.1:30001", got, ok)
	}
}

func TestAgentIndexMultiPortSelectionAndTieBreak(t *testing.T) {
	x := NewAgentIndex()
	doc := []byte("agent multi")
	label := labelOf(doc)
	now := time.Now()

	// Older pod publishes 4096 only; newer publishes 4096 and 8080.
	x.Update(publishingMultiPortPod(t, "old", doc, map[uint16]string{4096: "192.0.2.1:30001"}, now))
	x.Update(publishingMultiPortPod(t, "new", doc, map[uint16]string{4096: "192.0.2.2:30002", 8080: "192.0.2.2:30080"}, now.Add(time.Minute)))

	if got, ok := x.Lookup(label, 4096); !ok || got != "192.0.2.1:30001" {
		t.Fatalf("port 4096 = (%q, %v), want oldest pod", got, ok)
	}
	if got, ok := x.Lookup(label, 8080); !ok || got != "192.0.2.2:30080" {
		t.Fatalf("port 8080 = (%q, %v), want newer pod publishing 8080", got, ok)
	}

	// Removing the oldest pod fails port 4096 over to the newer pod.
	x.Delete("agents/old")
	if got, ok := x.Lookup(label, 4096); !ok || got != "192.0.2.2:30002" {
		t.Fatalf("port 4096 after deleting old = (%q, %v), want newer pod", got, ok)
	}

	// Equal timestamps break ties by namespace/name ascending.
	x.Delete("agents/new")
	x.Update(publishingPod(t, "b", doc, "192.0.2.2:30002", now))
	x.Update(publishingPod(t, "a", doc, "192.0.2.1:30001", now))
	if got, ok := x.Lookup(label, 4096); !ok || got != "192.0.2.1:30001" {
		t.Fatalf("equal-timestamp tie-break = (%q, %v), want agents/a", got, ok)
	}
}

func TestAgentIndexNilAndDeleteCleansResolved(t *testing.T) {
	var nilIndex *AgentIndex
	if got, ok := nilIndex.Lookup("any", 4096); ok || got != "" {
		t.Fatalf("nil Lookup = (%q, %v), want empty/false", got, ok)
	}

	x := NewAgentIndex()
	doc := []byte("agent solo")
	label := labelOf(doc)
	x.Update(publishingPod(t, "solo", doc, "192.0.2.1:30001", time.Now()))
	x.Delete("agents/solo")
	if _, ok := x.Lookup(label, 4096); ok {
		t.Fatal("deleted pod still resolved")
	}
	if _, leaked := x.resolved.Load(label); leaked {
		t.Fatal("deleted label remained in resolved map")
	}
}

func TestAgentIndexConcurrentUpdateHasNoTransientMiss(t *testing.T) {
	x := NewAgentIndex()
	docStable := []byte("agent stable")
	docChurn := []byte("agent churn")
	stableLabel := labelOf(docStable)
	churnLabel := labelOf(docChurn)
	now := time.Now()
	x.Update(publishingPod(t, "stable", docStable, "192.0.2.1:30001", now))

	var stop atomic.Bool
	var missed atomic.Bool
	var lookups atomic.Int64
	var ready sync.WaitGroup
	var wg sync.WaitGroup
	for range 4 {
		ready.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready.Done()
			for !stop.Load() {
				if _, ok := x.Lookup(stableLabel, 4096); !ok {
					missed.Store(true)
				}
				_, _ = x.Lookup(churnLabel, 4096)
				lookups.Add(1)
			}
		}()
	}
	ready.Wait()

	for i := range 200 {
		addr := fmt.Sprintf("192.0.2.1:%d", 30001+(i%4))
		x.Update(publishingPod(t, "stable", docStable, addr, now))
		if i%2 == 0 {
			x.Update(publishingPod(t, "churn", docChurn, "192.0.2.9:30009", now))
		} else {
			x.Delete("agents/churn")
		}
	}
	stop.Store(true)
	wg.Wait()

	if lookups.Load() == 0 {
		t.Fatal("reader goroutines performed no lookups")
	}
	if missed.Load() {
		t.Fatal("concurrent Update caused a transient Lookup miss for an active label")
	}
}

func BenchmarkAgentIndexLookupParallel(b *testing.B) {
	for _, podsPerLabel := range []int{1, 20} {
		b.Run(fmt.Sprintf("pods=%d", podsPerLabel), func(b *testing.B) {
			x := NewAgentIndex()
			now := time.Now()
			labels := make([]string, 64)
			for l := range labels {
				doc := fmt.Appendf(nil, "agent-%d", l)
				labels[l] = labelOf(doc)
				for p := range podsPerLabel {
					addr := fmt.Sprintf("192.0.2.%d:%d", (l%250)+1, 30000+p)
					x.Update(publishingPod(b, fmt.Sprintf("pod-%d-%d", l, p), doc, addr, now.Add(time.Duration(p)*time.Second)))
				}
			}

			b.Run("spread", func(b *testing.B) {
				var worker atomic.Uint64
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					i := worker.Add(1) * 7
					for pb.Next() {
						if _, ok := x.Lookup(labels[i&63], 4096); !ok {
							b.Error("label missing")
							return
						}
						i++
					}
				})
			})

			b.Run("hot", func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						if _, ok := x.Lookup(labels[0], 4096); !ok {
							b.Error("label missing")
							return
						}
					}
				})
			})
		})
	}
}

func BenchmarkAgentIndexUpdate(b *testing.B) {
	for _, numLabels := range []int{100, 1000} {
		b.Run(fmt.Sprintf("labels=%d", numLabels), func(b *testing.B) {
			x := NewAgentIndex()
			now := time.Now()
			doc0 := []byte("agent-0")
			for l := range numLabels {
				doc := fmt.Appendf(nil, "agent-%d", l)
				addr := fmt.Sprintf("192.0.2.%d:%d", (l%250)+1, 30000+(l/250))
				x.Update(publishingPod(b, fmt.Sprintf("pod-%d", l), doc, addr, now))
			}
			samePod := publishingPod(b, "pod-0", doc0, "192.0.2.1:30000", now)
			movedPod := publishingPod(b, "pod-0", doc0, "192.0.2.2:30001", now)

			b.Run("noop", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					x.Update(samePod)
				}
			})

			b.Run("change", func(b *testing.B) {
				b.ReportAllocs()
				pods := [2]*corev1.Pod{movedPod, samePod}
				i := 0
				for b.Loop() {
					x.Update(pods[i&1])
					i++
				}
			})
		})
	}
}
