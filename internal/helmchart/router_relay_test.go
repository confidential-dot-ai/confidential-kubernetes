package helmchart

import (
	"maps"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// TestRouterRelayWiring: in both charts ta-attest relays on a fixed port that
// the pod ruleset captures into the mesh endpoint, named by a headless Service
// over every router pod, and only router pods may reach it.
func TestRouterRelayWiring(t *testing.T) {
	t.Parallel()
	for name, render := range map[string]func(*testing.T, ...string) (string, error){
		"cloud":  helmTemplate,
		"worker": helmTemplateWorker,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := render(t)
			if err != nil {
				t.Fatalf("helm template: %v\n%s", err, out)
			}
			attest := renderedDeploymentContainer(t, out, "c8s-router", "ta-attest")
			assertContainerHasArg(t, "ta-attest", attest.Args, "--relay-port=8803")
			assertContainerHasArg(t, "ta-attest", attest.Args, "--relay-peers=c8s-router-relay.c8s-router.svc:8803")
			port, ok := findContainerPort(attest, "relay")
			if !ok || port.ContainerPort != 8803 || port.HostPort != 0 || port.Protocol != corev1.ProtocolTCP {
				t.Errorf("ta-attest relay port = %+v, %v, want TCP 8803 with no host port", port, ok)
			}
			// internal/cmds/nri-image-policy's routerListeners and the mesh
			// endpoint's ports: a port among them would reach ta-attest
			// without the mesh endpoint authenticating the peer.
			uncaptured := []int32{8443, 8444, 8080, 8081, 8403, int32(workloadclaims.MeshInboundPort), int32(workloadclaims.MeshHealthPort)}
			if slices.Contains(uncaptured, port.ContainerPort) {
				t.Errorf("relay port %d is not captured into the mesh endpoint", port.ContainerPort)
			}

			selector := renderedDeployment(t, out, "c8s-router").Spec.Selector.MatchLabels
			service := renderedService(t, out, "c8s-router-relay")
			if service.Spec.ClusterIP != corev1.ClusterIPNone || !service.Spec.PublishNotReadyAddresses || !maps.Equal(service.Spec.Selector, selector) {
				t.Errorf("relay Service spec = %+v, want headless, publishing not-ready router pods", service.Spec)
			}
			if len(service.Spec.Ports) != 1 || service.Spec.Ports[0].Port != 8803 || service.Spec.Ports[0].TargetPort.StrVal != "relay" {
				t.Errorf("relay Service ports = %+v, want 8803 to relay", service.Spec.Ports)
			}

			var policy networkingv1.NetworkPolicy
			if !findDoc(t, out, "NetworkPolicy", "c8s-router-relay", &policy) {
				t.Fatal("render is missing the relay NetworkPolicy")
			}
			if !maps.Equal(policy.Spec.PodSelector.MatchLabels, selector) || len(policy.Spec.Ingress) != 1 {
				t.Fatalf("relay policy = %+v, want one rule over the router pods", policy.Spec)
			}
			rule := policy.Spec.Ingress[0]
			if len(rule.From) != 1 || rule.From[0].NamespaceSelector != nil || rule.From[0].PodSelector == nil || !maps.Equal(rule.From[0].PodSelector.MatchLabels, selector) {
				t.Errorf("relay policy admits %+v, want the router pods alone", rule.From)
			}
			if len(rule.Ports) != 1 || rule.Ports[0].Port == nil || rule.Ports[0].Port.IntValue() != 8803 {
				t.Errorf("relay policy ports = %+v, want 8803 alone", rule.Ports)
			}
		})
	}
}
