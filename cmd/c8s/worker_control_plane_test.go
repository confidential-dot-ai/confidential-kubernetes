//go:build !c8s_node

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/worker"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

const (
	routerDeploymentKey = "Deployment/c8s-router/c8s-router"
	volumedDaemonSetKey = "DaemonSet/c8s-system/c8s-volumed"
	routerRevisionLabel = "confidential.ai/router-revision"
)

// workerChartDir is the c8s-worker chart in the repository layout.
var workerChartDir = filepath.Join("..", "..", "charts", "worker")

// workerRenderConfig is the worker image build's render configuration.
func workerRenderConfig() nodeImageRenderConfig {
	return nodeImageRenderConfig{
		platform:                  "sev-snp",
		kubeVersion:               "v1.36.7",
		chartDir:                  workerChartDir,
		imageDigest:               testDigest,
		imageRepository:           "registry.example.com/c8s-operator",
		armtlsMeshImageDigest:     nodeImageTestMeshDigest,
		armtlsMeshImageRepository: "registry.example.com/armtls-mesh",
		volumedImageDigest:        nodeImageTestVolumedDigest,
		volumedImageRepository:    "registry.example.com/volumed",
	}
}

// workerControlPlaneTestConfig is control-plane render's default configuration
// with the worker image build's render configuration.
func workerControlPlaneTestConfig() workerControlPlaneConfig {
	return workerControlPlaneConfig{
		nodeImageRenderConfig: workerRenderConfig(),
		webhookHost:           "127.0.0.1",
		routerReplicas:        1,
	}
}

// renderTestWorkerCluster is worker control-plane render's cluster.yaml for
// the worker image build's configuration on platform.
func renderTestWorkerCluster(t *testing.T, platform string) map[string]unstructured.Unstructured {
	t.Helper()
	cfg := workerControlPlaneTestConfig()
	cfg.platform = platform
	doc := &worker.Document{Kubernetes: worker.Kubernetes{ClusterDNS: "10.53.0.10"}}
	cluster, err := renderWorkerCluster(context.Background(), cfg, doc)
	if err != nil {
		t.Fatal(err)
	}
	return renderedObjects(t, cluster)
}

// renderedObjects decodes a multi-document render.
func renderedObjects(t *testing.T, data []byte) map[string]unstructured.Unstructured {
	t.Helper()
	objects := map[string]unstructured.Unstructured{}
	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for {
		var object unstructured.Unstructured
		if err := dec.Decode(&object.Object); errors.Is(err, io.EOF) {
			return objects
		} else if err != nil {
			t.Fatal(err)
		}
		if len(object.Object) > 0 {
			objects[strings.Join([]string{object.GetKind(), object.GetNamespace(), object.GetName()}, "/")] = object
		}
	}
}

// routerDeployment is the router Deployment of a render.
func routerDeployment(t *testing.T, objects map[string]unstructured.Unstructured) appsv1.Deployment {
	t.Helper()
	var d appsv1.Deployment
	data, err := yaml.Marshal(objects[routerDeploymentKey].Object)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &d); err != nil || len(d.Spec.Template.Spec.Containers) == 0 {
		t.Fatalf("no router Deployment: %v", err)
	}
	return d
}

func TestWorkerClusterHoldsTheWorkerChartsClusterObjects(t *testing.T) {
	t.Parallel()
	for _, platform := range []string{"sev-snp", "tdx"} {
		objects := renderTestWorkerCluster(t, platform)
		if got := slices.Sorted(maps.Keys(objects)); !slices.Equal(got, workerClusterObjects) {
			t.Fatalf("%s: objects = %v, want %v", platform, got, workerClusterObjects)
		}
		for _, key := range []string{"MutatingWebhookConfiguration//c8s-pod-injector", "ValidatingWebhookConfiguration//c8s-pod-validator"} {
			webhooks, _, _ := unstructured.NestedSlice(objects[key].Object, "webhooks")
			for _, hook := range webhooks {
				config := hook.(map[string]any)["clientConfig"].(map[string]any)
				if _, service := config["service"]; service || !strings.HasPrefix(config["url"].(string), "https://127.0.0.1:9443/") {
					t.Fatalf("%s clientConfig = %v, want the operator's host alone", key, config)
				}
			}
		}
		subjects, _, _ := unstructured.NestedSlice(objects["ClusterRoleBinding//c8s-operator"].Object, "subjects")
		operator := map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": operatorUser}
		if len(subjects) != 1 || !maps.Equal(subjects[0].(map[string]any), operator) {
			t.Fatalf("operator binding subjects = %v, want the user %s alone", subjects, operatorUser)
		}
		if ip, _, _ := unstructured.NestedString(objects["Service/kube-system/kube-dns"].Object, "spec", "clusterIP"); ip != "10.53.0.10" {
			t.Fatalf("kube-dns clusterIP = %q, want the document's clusterDNS", ip)
		}
		pod := routerDeployment(t, objects).Spec.Template.Spec
		for _, c := range slices.Concat(pod.InitContainers, pod.Containers) {
			if c.ImagePullPolicy != "IfNotPresent" {
				t.Fatalf("router container %s pulls %s, want IfNotPresent: a worker bakes none of its images", c.Name, c.ImagePullPolicy)
			}
		}
		if !maps.Equal(pod.NodeSelector, map[string]string{"confidential.ai/router-eligible": "true"}) {
			t.Fatalf("router nodeSelector = %v, want current Trust Authority eligibility", pod.NodeSelector)
		}
	}
}

// --pod-cvm-provider adds the provider's grants, bound to the operator's user.
func TestWorkerClusterGrantsThePodCVMProvider(t *testing.T) {
	t.Parallel()
	doc := &worker.Document{Kubernetes: worker.Kubernetes{ClusterDNS: "10.53.0.10"}}
	cfg := workerControlPlaneTestConfig()
	cfg.podCVMProvider = true
	cluster, err := renderWorkerCluster(context.Background(), cfg, doc)
	if err != nil {
		t.Fatal(err)
	}
	objects := renderedObjects(t, cluster)
	for _, key := range workerClusterPodCVMProviderObjects {
		if _, ok := objects[key]; !ok {
			t.Fatalf("no %s", key)
		}
	}
	operator := map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": operatorUser}
	for _, key := range []string{"ClusterRoleBinding//c8s-operator-pod-cvm", "RoleBinding/c8s-system/c8s-operator-pod-cvm"} {
		subjects, _, _ := unstructured.NestedSlice(objects[key].Object, "subjects")
		if len(subjects) != 1 || !maps.Equal(subjects[0].(map[string]any), operator) {
			t.Fatalf("%s subjects = %v, want the user %s alone", key, subjects, operatorUser)
		}
	}
	rules, _, _ := unstructured.NestedSlice(objects["ClusterRole//c8s-operator-pod-cvm"].Object, "rules")
	for _, want := range []string{"pods/status", "nodes", "events.k8s.io"} {
		if !strings.Contains(fmt.Sprint(rules), want) {
			t.Fatalf("provider ClusterRole lacks %s: %v", want, rules)
		}
	}
}

// --router-rolling-update rolls the router with a surge pod whose regular
// containers sleep before they stop. The allowlist entry the pod matches, its
// containers' images and argv, and every other object stay as rendered.
func TestWorkerClusterRouterRollingUpdate(t *testing.T) {
	t.Parallel()
	doc := &worker.Document{Kubernetes: worker.Kubernetes{ClusterDNS: "10.53.0.10"}}
	cfg := workerControlPlaneTestConfig()
	cfg.routerRollingUpdate = true
	cluster, err := renderWorkerCluster(context.Background(), cfg, doc)
	if err != nil {
		t.Fatal(err)
	}
	rolling := renderedObjects(t, cluster)
	recreate := renderTestWorkerCluster(t, cfg.platform)
	rolled, stock := routerDeployment(t, rolling), routerDeployment(t, recreate)

	strategy := rolled.Spec.Strategy
	if strategy.Type != appsv1.RollingUpdateDeploymentStrategyType || strategy.RollingUpdate == nil ||
		strategy.RollingUpdate.MaxSurge.String() != "1" || strategy.RollingUpdate.MaxUnavailable.String() != "0" {
		t.Fatalf("router strategy = %+v, want RollingUpdate with maxSurge 1 and maxUnavailable 0", strategy)
	}
	if got := stock.Spec.Strategy; got.Type != appsv1.RecreateDeploymentStrategyType || got.RollingUpdate != nil {
		t.Fatalf("default router strategy = %+v, want Recreate", got)
	}
	if got, want := routerEntryName(t, rolling), routerEntryName(t, recreate); got != want {
		t.Fatalf("router entry = %s, want %s", got, want)
	}
	grace := rolled.Spec.Template.Spec.TerminationGracePeriodSeconds
	for i := range rolled.Spec.Template.Spec.Containers {
		c := &rolled.Spec.Template.Spec.Containers[i]
		if c.Lifecycle == nil || c.Lifecycle.PreStop == nil || c.Lifecycle.PreStop.Sleep == nil ||
			grace == nil || c.Lifecycle.PreStop.Sleep.Seconds != 5 || c.Lifecycle.PreStop.Sleep.Seconds >= *grace {
			t.Errorf("container %s lifecycle = %+v, want a 5s preStop sleep within the pod grace period", c.Name, c.Lifecycle)
		}
		c.Lifecycle = nil
	}
	assertHandoverReadiness(t, rolled)
	resetReadiness(rolled, stock)
	rolled.Spec.Strategy = stock.Spec.Strategy
	if !reflect.DeepEqual(rolled, stock) {
		t.Error("the opt-in changed more than the router strategy, readiness and drain hooks")
	}
	delete(rolling, routerDeploymentKey)
	delete(recreate, routerDeploymentKey)
	if !reflect.DeepEqual(rolling, recreate) {
		t.Error("the opt-in changed resources other than the router Deployment")
	}
}

// --router-replicas runs that many routers under a disruption budget. A roll
// frees one worker's host ports at a time and goes on once the new router
// holds its routes. The allowlist entry and every other object stay.
func TestWorkerClusterRouterReplicas(t *testing.T) {
	t.Parallel()
	doc := &worker.Document{Kubernetes: worker.Kubernetes{ClusterDNS: "10.53.0.10"}}
	cfg := workerControlPlaneTestConfig()
	cfg.routerReplicas = 2
	cluster, err := renderWorkerCluster(context.Background(), cfg, doc)
	if err != nil {
		t.Fatal(err)
	}
	objects, stockObjects := renderedObjects(t, cluster), renderTestWorkerCluster(t, cfg.platform)
	if got, want := routerEntryName(t, objects), routerEntryName(t, stockObjects); got != want {
		t.Fatalf("router entry = %s, want %s", got, want)
	}
	router, stock := routerDeployment(t, objects), routerDeployment(t, stockObjects)

	if got := router.Spec.Replicas; got == nil || *got != 2 {
		t.Fatalf("router replicas = %v, want 2", got)
	}
	strategy := router.Spec.Strategy
	if strategy.Type != appsv1.RollingUpdateDeploymentStrategyType || strategy.RollingUpdate == nil ||
		strategy.RollingUpdate.MaxSurge.String() != "0" || strategy.RollingUpdate.MaxUnavailable.String() != "1" {
		t.Fatalf("router strategy = %+v, want RollingUpdate with maxSurge 0 and maxUnavailable 1", strategy)
	}
	hostPorts := 0
	for i := range router.Spec.Template.Spec.Containers {
		c := &router.Spec.Template.Spec.Containers[i]
		if c.Lifecycle == nil || c.Lifecycle.PreStop == nil || c.Lifecycle.PreStop.Sleep == nil {
			t.Errorf("container %s lifecycle = %+v, want a preStop sleep", c.Name, c.Lifecycle)
		}
		c.Lifecycle = nil
		for _, p := range c.Ports {
			if p.HostPort != 0 {
				hostPorts++
			}
		}
	}
	// They are what keeps two routers off one worker.
	if hostPorts == 0 {
		t.Error("the replicated router maps no host port")
	}
	assertHandoverReadiness(t, router)
	resetReadiness(router, stock)
	router.Spec.Strategy, router.Spec.Replicas = stock.Spec.Strategy, stock.Spec.Replicas
	if !reflect.DeepEqual(router, stock) {
		t.Error("the opt-in changed more than the router's replicas, strategy, readiness and drain hooks")
	}

	const budgetKey = "PodDisruptionBudget/c8s-router/c8s-router"
	var budget policyv1.PodDisruptionBudget
	stored, ok := objects[budgetKey]
	if !ok {
		t.Fatalf("no %s", budgetKey)
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(stored.Object, &budget); err != nil {
		t.Fatal(err)
	}
	if got := budget.Spec.MaxUnavailable; got == nil || got.String() != "1" {
		t.Errorf("disruption budget maxUnavailable = %v, want 1", got)
	}
	if got := budget.Spec.UnhealthyPodEvictionPolicy; got == nil || *got != policyv1.AlwaysAllow {
		t.Errorf("disruption budget unhealthyPodEvictionPolicy is not %s: a router that is not Ready would block a drain", policyv1.AlwaysAllow)
	}
	if !reflect.DeepEqual(budget.Spec.Selector, stock.Spec.Selector) {
		t.Errorf("disruption budget selector = %v, want the Deployment's %v", budget.Spec.Selector, stock.Spec.Selector)
	}
	delete(objects, budgetKey)
	delete(objects, routerDeploymentKey)
	delete(stockObjects, routerDeploymentKey)
	if !reflect.DeepEqual(objects, stockObjects) {
		t.Error("the opt-in changed resources other than the router Deployment and its budget")
	}
}

// assertHandoverReadiness checks that a router that takes over from another is
// Ready only once it holds the routes and a certificate for their hosts.
func assertHandoverReadiness(t *testing.T, router appsv1.Deployment) {
	t.Helper()
	pod := router.Spec.Template.Spec
	for name, want := range map[string]string{"nginx": "/readyz", "acme": "/handoverz"} {
		c, ok := findPodContainer(slices.Concat(pod.InitContainers, pod.Containers), name)
		if !ok || c.ReadinessProbe == nil || c.ReadinessProbe.HTTPGet == nil || c.ReadinessProbe.HTTPGet.Path != want {
			t.Errorf("container %s readiness = %+v, want GET %s", name, c.ReadinessProbe, want)
		}
	}
}

// resetReadiness drops the readiness probes of nginx and acme.
func resetReadiness(routers ...appsv1.Deployment) {
	for _, router := range routers {
		pod := router.Spec.Template.Spec
		for _, containers := range [][]corev1.Container{pod.InitContainers, pod.Containers} {
			for i := range containers {
				if name := containers[i].Name; name == "nginx" || name == "acme" {
					containers[i].ReadinessProbe = nil
				}
			}
		}
	}
}

// A replicated router fills its workers' host ports, so nothing that rolls
// with a surge pod combines with it.
func TestWorkerClusterRouterReplicasRefused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change func(*workerControlPlaneConfig)
	}{
		{"none", func(c *workerControlPlaneConfig) { c.routerReplicas = 0 }},
		{"above the bound", func(c *workerControlPlaneConfig) { c.routerReplicas = maxRouterReplicas + 1 }},
		{"rolling update", func(c *workerControlPlaneConfig) { c.routerRollingUpdate = true }},
		{"node ports", func(c *workerControlPlaneConfig) { c.routerNodePorts = &routerNodePorts{revision: "r2"} }},
	}
	for _, tc := range tests {
		cfg := workerControlPlaneTestConfig()
		cfg.document, cfg.outputDir, cfg.routerReplicas = "document.json", t.TempDir(), 2
		tc.change(&cfg)
		if err := renderWorkerControlPlane(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "--router-replicas") {
			t.Errorf("%s: renderWorkerControlPlane() = %v, want --router-replicas refused", tc.name, err)
		}
	}
}

// renderNodePortWorkerCluster is control-plane render's cluster.yaml with
// --router-node-ports at revision.
func renderNodePortWorkerCluster(t *testing.T, platform, revision string) map[string]unstructured.Unstructured {
	t.Helper()
	cfg := workerControlPlaneTestConfig()
	cfg.platform = platform
	cfg.routerNodePorts = &routerNodePorts{
		revision: revision,
		https:    defaultRouterHTTPSNodePort, acme: defaultRouterACMENodePort, candidate: defaultRouterCandidateNodePort,
	}
	doc := &worker.Document{Kubernetes: worker.Kubernetes{ClusterDNS: "10.53.0.10"}}
	cluster, err := renderWorkerCluster(context.Background(), cfg, doc)
	if err != nil {
		t.Fatal(err)
	}
	return renderedObjects(t, cluster)
}

// --router-node-ports publishes the router on NodePorts: its pod maps no host
// port, so a surge pod fits beside the old one on a single worker, and the
// launch the release's router entry admits is otherwise the default's.
func TestWorkerClusterRouterNodePorts(t *testing.T) {
	t.Parallel()
	for _, platform := range []string{"sev-snp", "tdx"} {
		objects := renderNodePortWorkerCluster(t, platform, "attempt-2")
		stockObjects := renderTestWorkerCluster(t, platform)
		want := slices.Sorted(slices.Values(slices.Concat(workerClusterObjects, workerClusterRouterNodePortObjects)))
		if got := slices.Sorted(maps.Keys(objects)); !slices.Equal(got, want) {
			t.Fatalf("%s: objects = %v, want %v", platform, got, want)
		}
		if got, stock := routerEntryName(t, objects), routerEntryName(t, stockObjects); got != stock {
			t.Fatalf("%s: router entry = %s, want %s", platform, got, stock)
		}
		router, stock := routerDeployment(t, objects), routerDeployment(t, stockObjects)

		strategy := router.Spec.Strategy
		if strategy.Type != appsv1.RollingUpdateDeploymentStrategyType || strategy.RollingUpdate == nil ||
			strategy.RollingUpdate.MaxSurge.String() != "1" || strategy.RollingUpdate.MaxUnavailable.String() != "0" {
			t.Fatalf("%s: router strategy = %+v, want RollingUpdate with maxSurge 1 and maxUnavailable 0", platform, strategy)
		}
		pod := &router.Spec.Template
		if got := pod.Labels[routerRevisionLabel]; got != "attempt-2" {
			t.Errorf("%s: revision label = %q, want attempt-2", platform, got)
		}
		wantGates := []corev1.PodReadinessGate{{ConditionType: "confidential.ai/router-verified"}}
		if !reflect.DeepEqual(pod.Spec.ReadinessGates, wantGates) {
			t.Errorf("%s: readiness gates = %+v, want %+v", platform, pod.Spec.ReadinessGates, wantGates)
		}
		for _, c := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
			for _, p := range c.Ports {
				if p.HostPort != 0 {
					t.Errorf("%s: container %s maps host port %d", platform, c.Name, p.HostPort)
				}
			}
		}
		for i := range pod.Spec.Containers {
			if l := pod.Spec.Containers[i].Lifecycle; l == nil || l.PreStop == nil || l.PreStop.Sleep == nil || l.PreStop.Sleep.Seconds != 5 {
				t.Errorf("%s: container %s lifecycle = %+v, want a 5s preStop sleep", platform, pod.Spec.Containers[i].Name, l)
			}
			pod.Spec.Containers[i].Lifecycle = nil
		}
		for i := range stock.Spec.Template.Spec.Containers {
			for j := range stock.Spec.Template.Spec.Containers[i].Ports {
				stock.Spec.Template.Spec.Containers[i].Ports[j].HostPort = 0
			}
		}
		assertHandoverReadiness(t, router)
		resetReadiness(router, stock)
		delete(pod.Labels, routerRevisionLabel)
		pod.Spec.ReadinessGates = nil
		router.Spec.Strategy = stock.Spec.Strategy
		if !reflect.DeepEqual(router, stock) {
			t.Errorf("%s: the router Deployment differs from the default beyond its strategy, readiness, drain hooks, host ports, revision label and readiness gate", platform)
		}

		selector := router.Spec.Selector.MatchLabels
		revision := maps.Clone(selector)
		revision[routerRevisionLabel] = "attempt-2"
		for _, tc := range []struct {
			name, target    string
			port, nodePort  int32
			selector        map[string]string
			publishNotReady bool
		}{
			{"c8s-router-https", "https", 443, defaultRouterHTTPSNodePort, selector, false},
			{"c8s-router-acme", "http", 80, defaultRouterACMENodePort, revision, true},
			{"c8s-router-candidate", "https", 443, defaultRouterCandidateNodePort, revision, true},
		} {
			svc := renderedService(t, objects, "Service/c8s-router/"+tc.name)
			if svc.Spec.Type != corev1.ServiceTypeNodePort || svc.Spec.PublishNotReadyAddresses != tc.publishNotReady ||
				!maps.Equal(svc.Spec.Selector, tc.selector) || len(svc.Spec.Ports) != 1 {
				t.Fatalf("%s: %s spec = %+v", platform, tc.name, svc.Spec)
			}
			p := svc.Spec.Ports[0]
			if p.Port != tc.port || p.NodePort != tc.nodePort || p.TargetPort.String() != tc.target || p.Protocol != corev1.ProtocolTCP {
				t.Errorf("%s: %s port = %+v, want %d -> %s on NodePort %d", platform, tc.name, p, tc.port, tc.target, tc.nodePort)
			}
			nginx, _ := findPodContainer(router.Spec.Template.Spec.Containers, "nginx")
			if !slices.ContainsFunc(nginx.Ports, func(c corev1.ContainerPort) bool { return c.Name == tc.target }) {
				t.Errorf("%s: %s targets %s, which nginx does not name", platform, tc.name, tc.target)
			}
		}

		for _, key := range slices.Concat([]string{routerDeploymentKey}, workerClusterRouterNodePortObjects) {
			delete(objects, key)
		}
		delete(stockObjects, routerDeploymentKey)
		if !reflect.DeepEqual(objects, stockObjects) {
			t.Errorf("%s: --router-node-ports changed objects other than the router Deployment", platform)
		}
	}
}

// renderedService is the Service key names in a render.
func renderedService(t *testing.T, objects map[string]unstructured.Unstructured, key string) corev1.Service {
	t.Helper()
	var svc corev1.Service
	data, err := yaml.Marshal(objects[key].Object)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &svc); err != nil {
		t.Fatal(err)
	}
	return svc
}

// A new revision changes the router's pod template, so the Deployment rolls
// the same images again; the same inputs render the same objects.
func TestWorkerClusterRouterRevisionRollsThePodTemplate(t *testing.T) {
	t.Parallel()
	first := renderNodePortWorkerCluster(t, "sev-snp", "attempt-1")
	again := renderNodePortWorkerCluster(t, "sev-snp", "attempt-1")
	next := renderNodePortWorkerCluster(t, "sev-snp", "attempt-2")
	if !reflect.DeepEqual(first, again) {
		t.Error("the same inputs rendered different objects")
	}
	if reflect.DeepEqual(routerDeployment(t, first).Spec.Template, routerDeployment(t, next).Spec.Template) {
		t.Error("a new revision left the router's pod template unchanged")
	}
}

func TestWorkerControlPlaneRefusesBadRouterNodePorts(t *testing.T) {
	t.Parallel()
	valid := routerNodePorts{revision: "attempt-1", https: 30443, acme: 30080, candidate: 30444}
	for name, mutate := range map[string]func(*routerNodePorts){
		"no revision":            func(p *routerNodePorts) { p.revision = "" },
		"revision not a label":   func(p *routerNodePorts) { p.revision = "Attempt_1" },
		"revision too long":      func(p *routerNodePorts) { p.revision = strings.Repeat("a", 64) },
		"https equals acme":      func(p *routerNodePorts) { p.https = p.acme },
		"candidate equals https": func(p *routerNodePorts) { p.candidate = p.https },
		"port zero":              func(p *routerNodePorts) { p.acme = 0 },
		"port above 65535":       func(p *routerNodePorts) { p.candidate = 65536 },
	} {
		p := valid
		mutate(&p)
		if err := p.validate(); err == nil {
			t.Errorf("%s: %+v validated", name, p)
		}
	}
	if err := valid.validate(); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--router-revision=attempt-1", "--router-https-node-port=30443", "--router-acme-node-port=30081", "--router-candidate-node-port=30445"} {
		cmd := newWorkerControlPlaneCmd()
		cmd.SetArgs([]string{"render", flag, "--document", "unread.yaml", "--output-dir", t.TempDir()})
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--router-node-ports") {
			t.Errorf("%s without --router-node-ports: %v", flag, err)
		}
	}
}

// routerEntryName is the allowlist entry the router pod's c8s-cert sidecar is
// pinned to, which is the entry its launch has to match.
func routerEntryName(t *testing.T, objects map[string]unstructured.Unstructured) string {
	t.Helper()
	for _, container := range routerDeployment(t, objects).Spec.Template.Spec.InitContainers {
		for _, arg := range container.Args {
			if name, pinned := strings.CutPrefix(arg, "--expected-workload="); pinned {
				return name
			}
		}
	}
	t.Fatal("no container of the router pod names its allowlist entry")
	return ""
}

// The router a cluster of workers holds is the one the worker image's seed,
// and so its floor, pins.
func TestWorkerClusterRouterIsTheImagesSeededRouter(t *testing.T) {
	t.Parallel()
	for _, platform := range []string{"sev-snp", "tdx"} {
		cfg := workerRenderConfig()
		cfg.platform = platform
		cfg.outputDir = t.TempDir()
		if err := renderNodeImage(context.Background(), cfg, io.Discard); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(cfg.outputDir, "allowlist-seed.json"))
		if err != nil {
			t.Fatal(err)
		}
		seed, err := pkgallowlist.ParseJSON(data)
		if err != nil {
			t.Fatal(err)
		}
		name := routerEntryName(t, renderTestWorkerCluster(t, platform))
		if _, seeded := seed.Workloads[name]; !seeded {
			t.Errorf("%s: the cluster's router is pinned to %s, which the image's seed does not hold", platform, name)
		}
	}
}

// volumedDaemonSet is the volumed DaemonSet of a render.
func volumedDaemonSet(t *testing.T, objects map[string]unstructured.Unstructured) appsv1.DaemonSet {
	t.Helper()
	var ds appsv1.DaemonSet
	data, err := yaml.Marshal(objects[volumedDaemonSetKey].Object)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &ds); err != nil || len(ds.Spec.Template.Spec.Containers) != 1 {
		t.Fatalf("no volumed DaemonSet of one container: %v", err)
	}
	return ds
}

// volumed opens encrypted volumes for the pods on its worker, so the DaemonSet
// runs one privileged root container per worker in the host PID namespace,
// replacing it one worker at a time.
func TestWorkerClusterVolumedRunsOnEveryWorker(t *testing.T) {
	t.Parallel()
	ds := volumedDaemonSet(t, renderTestWorkerCluster(t, "sev-snp"))
	if ds.Spec.UpdateStrategy.Type != appsv1.RollingUpdateDaemonSetStrategyType {
		t.Errorf("update strategy = %q, want a rolling update", ds.Spec.UpdateStrategy.Type)
	}
	pod := ds.Spec.Template.Spec
	if !pod.HostPID {
		t.Error("the pod does not share the host PID namespace, so a caller's peer credentials resolve to 0")
	}
	if !pod.HostNetwork {
		t.Error("the pod is on the pod network, where the enforcer holds it for a mesh endpoint it does not run")
	}
	if pod.NodeSelector["confidential.ai/worker"] != "true" {
		t.Errorf("node selector = %v, want the workers alone: a control-plane node blocks the rollout", pod.NodeSelector)
	}
	if pod.ServiceAccountName == "" || pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken {
		t.Errorf("the pod runs as %q with a mounted token, want its own account and none", pod.ServiceAccountName)
	}
	c := pod.Containers[0]
	if want := "registry.example.com/volumed@" + nodeImageTestVolumedDigest; c.Image != want {
		t.Errorf("image = %q, want %q, the image carrying cryptsetup", c.Image, want)
	}
	security := c.SecurityContext
	if security == nil || security.Privileged == nil || !*security.Privileged ||
		security.RunAsUser == nil || *security.RunAsUser != 0 {
		t.Errorf("container security context = %+v, want privileged and root", security)
	}
	wantArgs := []string{
		"--socket-dir=" + hostNriRuntimeDir,
		"--state-dir=/var/lib/c8s/volumed",
		"--kubelet-root=/var/lib/kubelet",
	}
	if !slices.Equal(c.Args, wantArgs) {
		t.Errorf("args = %v, want %v", c.Args, wantArgs)
	}
	hostPaths := map[string]string{}
	for _, v := range pod.Volumes {
		if v.HostPath == nil {
			t.Fatalf("volume %s is no host path: volumed acts on the node alone", v.Name)
		}
		hostPaths[v.Name] = v.HostPath.Path
	}
	mounted := map[string]string{}
	for _, m := range c.VolumeMounts {
		mounted[m.MountPath] = hostPaths[m.Name]
		if m.MountPath == "/var/lib/kubelet" &&
			(m.MountPropagation == nil || *m.MountPropagation != corev1.MountPropagationBidirectional) {
			t.Error("the kubelet directory is not mounted bidirectionally, so a mount made here never reaches the pod")
		}
	}
	want := map[string]string{
		"/var/lib/kubelet":     "/var/lib/kubelet",
		"/var/lib/c8s/volumed": "/var/lib/c8s/volumed",
		"/dev":                 "/dev",
		"/sys":                 "/sys",
		"/sys/fs/cgroup":       "/sys/fs/cgroup",
		hostNriRuntimeDir:      hostNriRuntimeDir,
	}
	if !maps.Equal(mounted, want) {
		t.Errorf("mounts = %v, want %v", mounted, want)
	}
}

// The seed's entry for the volumed DaemonSet is a launch a component set can
// publish as a node service: one container with its command, args, env and
// mounts pinned.
func TestWorkerSeedsVolumedAsANodeService(t *testing.T) {
	t.Parallel()
	cfg := workerRenderConfig()
	cfg.outputDir = t.TempDir()
	if err := renderNodeImage(context.Background(), cfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(cfg.outputDir, "allowlist-seed.json"))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := pkgallowlist.ParseJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	name, entry := seededEntry(t, seed, "c8s-volumed-")
	entry.NodeService = true
	set, err := json.Marshal(pkgallowlist.Allowlist{
		Schema:    pkgallowlist.Schema,
		Workloads: map[string]pkgallowlist.Workload{},
		Components: map[string]pkgallowlist.ComponentSet{
			nodeImageTestSetVersion: {Entries: map[string]pkgallowlist.Workload{name: entry}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	published, err := pkgallowlist.ParseJSON(set)
	if err != nil {
		t.Fatalf("the seed's %s entry is no node service: %v", name, err)
	}
	if !published.Components[nodeImageTestSetVersion].Entries[name].NodeService {
		t.Error("the node-service mark was lost")
	}
}

// seededEntry is the seed's one entry named with prefix.
func seededEntry(t *testing.T, seed *pkgallowlist.Allowlist, prefix string) (string, pkgallowlist.Workload) {
	t.Helper()
	var names []string
	for name := range seed.Workloads {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	if len(names) != 1 {
		t.Fatalf("the seed holds the %s* entries %v, want one", prefix, names)
	}
	return names[0], seed.Workloads[names[0]]
}
