//go:build !c8s_node

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"k8s.io/apimachinery/pkg/util/validation"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/worker"
)

// webhookPort is the port the operator's webhook serves on (controller-runtime's).
const webhookPort = "9443"

// The objects a cluster of workers holds, and those the worker image bakes
// instead. Any other object fails the render, so a new template of the worker
// chart is a decision for workers.
var (
	workerClusterObjects = []string{
		"ClusterRole//c8s-operator",
		"ClusterRole//c8s-router",
		"ClusterRole//c8s-worker-cilium",
		"ClusterRole//c8s-worker-cilium-operator",
		"ClusterRoleBinding//c8s-operator",
		"ClusterRoleBinding//c8s-router",
		"ClusterRoleBinding//c8s-worker-bootstrap",
		"ClusterRoleBinding//c8s-worker-bootstrap-client-cert",
		"ClusterRoleBinding//c8s-worker-cilium",
		"ClusterRoleBinding//c8s-worker-cilium-operator",
		"ClusterRoleBinding//c8s-worker-client-cert-renewal",
		"ClusterRoleBinding//c8s-worker-kube-proxy",
		"CustomResourceDefinition//confidentialworkloads.confidential.ai",
		"DaemonSet/c8s-system/c8s-volumed",
		"Deployment/c8s-router/c8s-router",
		"MutatingWebhookConfiguration//c8s-pod-injector",
		"Namespace//c8s-cds",
		"Namespace//c8s-router",
		"Namespace//c8s-system",
		"NetworkPolicy/c8s-router/c8s-router-ingress",
		"NetworkPolicy/c8s-router/c8s-router-relay",
		"Role/c8s-cds/cds-store",
		"Role/kube-system/c8s-worker-cilium-operator-lease",
		"RoleBinding/c8s-cds/cds-store",
		"RoleBinding/kube-system/c8s-worker-cilium-operator-lease",
		"Secret/c8s-cds/cds-store-token",
		"Service/c8s-router/c8s-router",
		"Service/c8s-router/c8s-router-relay",
		"Service/kube-system/dcgm-exporter",
		"Service/kube-system/kube-dns",
		"ServiceAccount/c8s-cds/cds-store",
		"ServiceAccount/c8s-router/c8s-router",
		"ServiceAccount/c8s-system/c8s-volumed",
		"ValidatingWebhookConfiguration//c8s-pod-validator",
	}
	workerImageObjects = []string{
		"ConfigMap/c8s-system/c8s-allowlist-seed",
	}
	// The router's NodePort Services, held only with --router-node-ports.
	workerClusterRouterNodePortObjects = []string{
		"Service/c8s-router/c8s-router-acme",
		"Service/c8s-router/c8s-router-candidate",
		"Service/c8s-router/c8s-router-https",
	}
	// The routers' disruption budget, held only with --router-replicas above 1.
	workerClusterRouterReplicasObjects = []string{
		"PodDisruptionBudget/c8s-router/c8s-router",
	}
	// The operator's Pod CVM provider grants, held only with --pod-cvm-provider.
	workerClusterPodCVMProviderObjects = []string{
		"ClusterRole//c8s-operator-pod-cvm",
		"ClusterRoleBinding//c8s-operator-pod-cvm",
		"Role/c8s-system/c8s-operator-pod-cvm",
		"RoleBinding/c8s-system/c8s-operator-pod-cvm",
	}
)

type workerControlPlaneConfig struct {
	nodeImageRenderConfig
	document    string
	webhookHost string
	// podCVMProvider grants the operator what its Pod CVM provider needs.
	podCVMProvider bool
	// routerReplicas is how many router pods run, each on its own worker.
	routerReplicas int
	// routerRollingUpdate rolls the router with a surge pod instead of Recreate.
	routerRollingUpdate bool
	// routerNodePorts, when set, publishes the router on NodePorts instead of
	// host ports.
	routerNodePorts *routerNodePorts
}

// routerNodePorts is the router's NodePorts and the revision label of the pods
// its revision's Services select.
type routerNodePorts struct {
	revision               string
	https, acme, candidate int
}

// maxRouterReplicas bounds --router-replicas, as the chart's schema does: each
// router orders its own certificate for the same names, which a public CA
// limits to a few a week, and each asks every other for sessions it lacks.
const maxRouterReplicas = 3

// The router's NodePorts when --router-node-ports names none.
const (
	defaultRouterHTTPSNodePort     = 30443
	defaultRouterACMENodePort      = 30080
	defaultRouterCandidateNodePort = 30444
)

func (p routerNodePorts) validate() error {
	if p.revision == "" {
		return fmt.Errorf("--router-node-ports requires --router-revision")
	}
	if errs := validation.IsDNS1123Label(p.revision); len(errs) != 0 {
		return fmt.Errorf("--router-revision %q: %s", p.revision, strings.Join(errs, "; "))
	}
	ports := []int{p.https, p.acme, p.candidate}
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("router NodePort %d is not a TCP port", port)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(ports)))) != len(ports) {
		return fmt.Errorf("the router's https, acme and candidate NodePorts %v must differ", ports)
	}
	return nil
}

func newWorkerControlPlaneCmd() *cobra.Command {
	var cfg workerControlPlaneConfig
	var nodePorts bool
	var ports routerNodePorts
	cmd := &cobra.Command{Use: "control-plane", Short: "Render what a control plane outside the workers holds"}
	render := &cobra.Command{
		Use:   "render",
		Short: "Render the objects a cluster of workers holds",
		Long: `Render, into --output-dir/cluster.yaml, the objects a cluster of workers holds:
the c8s-worker chart's CRD, its cluster templates and its control-plane
subchart, with the operator's webhooks at https://<--webhook-host>:9443, its
grants bound to the user c8s-operator, and the kube-dns Service at the
document's clusterDNS. The image flags must be the worker image build's, so the
router this renders is the one its floor pins. --pod-cvm-provider adds the
grants the operator's Pod CVM provider needs (run the operator with
--pod-cvm-provider-config); its records are Secrets in c8s-system.
--router-replicas 2 or 3 runs that many routers, each on its own router-eligible
worker, with a disruption budget; a roll replaces one at a time. With fewer such
workers the rest stay Pending and a roll never completes.
--router-rolling-update rolls the router onto another router-eligible worker
before stopping the old pod, whose containers sleep 5s before they stop; with
one such worker the roll never completes.
--router-node-ports publishes the router on NodePorts instead of host ports and
rolls it as --router-rolling-update does, on a single router-eligible worker as
well. c8s-router-https serves Ready routers; c8s-router-acme (HTTP) and
c8s-router-candidate (HTTPS) serve the pods labelled --router-revision, Ready or
not. A router pod is Ready only once its confidential.ai/router-verified
condition is True, which nothing in c8s sets.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if nodePorts {
				cfg.routerNodePorts = &ports
			} else if f := cmd.Flags(); f.Changed("router-revision") || f.Changed("router-https-node-port") ||
				f.Changed("router-acme-node-port") || f.Changed("router-candidate-node-port") {
				return fmt.Errorf("--router-revision and the router NodePort flags need --router-node-ports")
			}
			return renderWorkerControlPlane(cmd.Context(), cfg)
		},
	}
	f := render.Flags()
	f.StringVar(&cfg.document, "document", "", "the workers' document (required)")
	f.StringVar(&cfg.webhookHost, "webhook-host", "127.0.0.1", "host the API server reaches the operator's webhook at")
	f.StringVar(&cfg.platform, "hardware-platform", "", "CPU TEE: tdx or sev-snp (required)")
	f.StringVar(&cfg.kubeVersion, "kube-version", "", "the worker image's Kubernetes semantic version (required)")
	f.StringVar(&cfg.imageDigest, "image-digest", "", "digest of the operator/get-cert container image (sha256:..., required)")
	f.StringVar(&cfg.imageRepository, "image-repository", "", "operator/get-cert container repository; empty uses the chart default")
	f.StringVar(&cfg.armtlsMeshImageDigest, "armtls-mesh-image-digest", "", "digest of the armTLS mesh container image (sha256:..., required)")
	f.StringVar(&cfg.armtlsMeshImageRepository, "armtls-mesh-image-repository", "", "armTLS mesh container repository; empty uses the chart default")
	f.StringVar(&cfg.volumedImageDigest, "volumed-image-digest", "", "digest of the volumed container image (sha256:..., required)")
	f.StringVar(&cfg.volumedImageRepository, "volumed-image-repository", "", "volumed container repository; empty uses the chart default")
	f.StringVar(&cfg.chartDir, "chart-dir", "", "c8s-worker chart directory; empty uses the chart bundled in this binary")
	f.StringVar(&cfg.outputDir, "output-dir", "", "directory for cluster.yaml (required)")
	f.BoolVar(&cfg.podCVMProvider, "pod-cvm-provider", false, "grant the operator's Pod CVM provider its nodes, pods/status and c8s-system Secrets")
	f.IntVar(&cfg.routerReplicas, "router-replicas", 1, "router pods, each on its own router-eligible worker (1 to 3); above 1 excludes --router-rolling-update and --router-node-ports")
	f.BoolVar(&cfg.routerRollingUpdate, "router-rolling-update", false, "roll the router with maxSurge 1 and maxUnavailable 0 instead of Recreate, its containers sleeping 5s before they stop; needs a second router-eligible worker")
	f.BoolVar(&nodePorts, "router-node-ports", false, "publish the router on NodePorts instead of host ports and roll it with a surge pod, on one router-eligible worker as well")
	f.StringVar(&ports.revision, "router-revision", "", "the router pods' revision label, new for each roll (required with --router-node-ports)")
	f.IntVar(&ports.https, "router-https-node-port", defaultRouterHTTPSNodePort, "NodePort of the Ready routers' HTTPS")
	f.IntVar(&ports.acme, "router-acme-node-port", defaultRouterACMENodePort, "NodePort of the revision's HTTP, for ACME HTTP-01 challenges")
	f.IntVar(&ports.candidate, "router-candidate-node-port", defaultRouterCandidateNodePort, "NodePort of the revision's HTTPS, Ready or not")
	cmd.AddCommand(render, newWorkerCredentialsCmd())
	return cmd
}

func renderWorkerControlPlane(ctx context.Context, cfg workerControlPlaneConfig) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if cfg.document == "" || cfg.webhookHost == "" {
		return fmt.Errorf("--document and --webhook-host are required")
	}
	if cfg.routerReplicas < 1 || cfg.routerReplicas > maxRouterReplicas {
		return fmt.Errorf("--router-replicas must be between 1 and %d, got %d", maxRouterReplicas, cfg.routerReplicas)
	}
	if cfg.routerReplicas > 1 && (cfg.routerRollingUpdate || cfg.routerNodePorts != nil) {
		return fmt.Errorf("--router-replicas above 1 excludes --router-rolling-update and --router-node-ports")
	}
	if cfg.routerNodePorts != nil {
		if err := cfg.routerNodePorts.validate(); err != nil {
			return err
		}
	}
	data, err := os.ReadFile(cfg.document)
	if err != nil {
		return err
	}
	doc, err := worker.Parse(data)
	if err != nil {
		return fmt.Errorf("--document: %w", err)
	}
	render, cleanup, err := cfg.resolveWorkerChart()
	if err != nil {
		return err
	}
	defer cleanup()
	cfg.nodeImageRenderConfig = render
	cluster, err := renderWorkerCluster(ctx, cfg, doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.outputDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(cfg.outputDir, "cluster.yaml"), cluster, 0o644)
}

// renderWorkerCluster renders the objects a cluster of workers holds for doc,
// with the operator's webhooks at cfg.webhookHost.
func renderWorkerCluster(ctx context.Context, cfg workerControlPlaneConfig, doc *worker.Document) ([]byte, error) {
	args := []string{
		"--include-crds",
		"--set-string", "clusterDNS=" + doc.Kubernetes.ClusterDNS,
		"--set-string", "controlPlane.webhook.url=" + operatorWebhookBaseURL(cfg.webhookHost),
	}
	held := workerClusterObjects
	if cfg.podCVMProvider {
		args = append(args, "--set", "operator.podCVMProvider.enabled=true")
		held = slices.Sorted(slices.Values(slices.Concat(held, workerClusterPodCVMProviderObjects)))
	}
	if cfg.routerReplicas > 1 {
		args = append(args, "--set", fmt.Sprintf("router.replicas=%d", cfg.routerReplicas))
		held = slices.Sorted(slices.Values(slices.Concat(held, workerClusterRouterReplicasObjects)))
	}
	if cfg.routerRollingUpdate {
		args = append(args, "--set", "router.rollingUpdate=true")
	}
	if p := cfg.routerNodePorts; p != nil {
		args = append(args,
			"--set-string", "router.nodePorts.revision="+p.revision,
			"--set", fmt.Sprintf("router.nodePorts.https=%d,router.nodePorts.acme=%d,router.nodePorts.candidate=%d", p.https, p.acme, p.candidate),
		)
		held = slices.Sorted(slices.Values(slices.Concat(held, workerClusterRouterNodePortObjects)))
	}
	rendered, err := templateWorkerChart(ctx, cfg.nodeImageRenderConfig, args...)
	if err != nil {
		return nil, err
	}
	return selectWorkerClusterObjects(rendered, held)
}

// selectWorkerClusterObjects is the render's documents a cluster of workers
// holds, the objects named in want, each as helm wrote it.
func selectWorkerClusterObjects(rendered []byte, want []string) ([]byte, error) {
	var out bytes.Buffer
	var held []string
	reader := k8syaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(rendered)))
	for {
		document, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the worker chart's render: %w", err)
		}
		key, err := renderedObjectKey(document)
		if err != nil {
			return nil, err
		}
		if key == "" || slices.Contains(workerImageObjects, key) {
			continue
		}
		if !slices.Contains(want, key) {
			return nil, fmt.Errorf("the worker chart renders %s, which a cluster of workers neither holds nor leaves to the image", key)
		}
		out.WriteString("---\n")
		out.Write(document)
		held = append(held, key)
	}
	for _, key := range want {
		if !slices.Contains(held, key) {
			return nil, fmt.Errorf("the worker chart rendered no %s", key)
		}
	}
	return out.Bytes(), nil
}

// renderedObjectKey is the document's object as kind/namespace/name, and "" for
// a document that declares no object.
func renderedObjectKey(document []byte) (string, error) {
	var object struct {
		Kind     string `json:"kind"`
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
	}
	if err := yaml.Unmarshal(document, &object); err != nil {
		return "", fmt.Errorf("the worker chart's render: %w", err)
	}
	if object.Kind == "" {
		return "", nil
	}
	return strings.Join([]string{object.Kind, object.Metadata.Namespace, object.Metadata.Name}, "/"), nil
}

// operatorWebhookBaseURL is the URL the API server reaches the operator's
// webhooks at, which the chart appends each webhook's path to.
func operatorWebhookBaseURL(host string) string {
	return "https://" + net.JoinHostPort(host, webhookPort)
}
