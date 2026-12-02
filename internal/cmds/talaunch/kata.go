package talaunch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/kataguest"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
)

// The files `c8s ta config kata` writes.
const (
	kataPodFile       = "pod.yaml"
	kataConfigMapFile = "launch-configmap.yaml"
	kataDocumentFile  = "launch.toml"
	kataPolicyFile    = "policy.rego"
)

// maxPin leaves the ConfigMap `c8s install` keeps a pin in room for the
// Trust Authority's address beside it.
const maxPin = 1<<20 - 4096

type kataOptions struct {
	dir, config, image, namespace, podName, runtimeClass string
	platform, manifest                                   string
	vcpus                                                []int
	genpolicy, genpolicyDefaults, taskDir                string
	logs                                                 bool
}

func newKataCmd() *cobra.Command {
	var opts kataOptions
	cmd := &cobra.Command{
		Use:   "kata",
		Short: "Write what a Trust Authority pod under a Kata Containers runtime is launched and verified with",
		Long: `Write, from a Trust Authority configuration, everything a pod under a Kata
Containers runtime is launched and verified with:

  <out>/pod.yaml               the pod, carrying the initdata document
  <out>/launch-configmap.yaml  the same document, for the Trust Authority to read
  <out>/launch.toml            the initdata document: the configuration and the policy
  <out>/policy.rego            the agent policy the document carries
  <out>/ta-pin.json            the measurements document its clients pin it with

Both containers of the pod run from --image, the trust-authority-kata image.
The policy is genpolicy's for that pod, matched to a guest that pulls its own
images, plus a rule that admits that image digest alone. genpolicy must be
the one of the cluster's Kata release; this command accepts the output of
3.30 and refuses any it does not recognise.

The pod, its name and its namespace are fixed by the policy: create the two
manifests unchanged, with kubectl create, which does not copy the document
into a second annotation. docs/cloud-ta.md, "Under a Kata Containers runtime".`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := writeKata(cmd.Context(), opts); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wrote %s: create %s and %s, then verify with %s\n",
				opts.dir, kataConfigMapFile, kataPodFile, taconfig.PinFile)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.dir, "out", "", "directory to create the outputs in (must not exist)")
	f.StringVar(&opts.config, "config", "", "the Trust Authority configuration, the ta-config.yaml `c8s ta config new` wrote")
	f.StringVar(&opts.image, "image", "", "the trust-authority-kata image, by digest (<repository>@sha256:<hex>)")
	f.StringVar(&opts.namespace, "namespace", "", "namespace the pod runs in; the policy names it")
	f.StringVar(&opts.podName, "pod-name", "ta-0", "name of the pod; the policy names it")
	f.StringVar(&opts.platform, "platform", "", "TEE platform of the Kata guest: sev-snp or tdx")
	f.StringVar(&opts.runtimeClass, "runtime-class", "", "the pod's runtime class (default kata-qemu-tdx or kata-qemu-snp, by --platform)")
	f.StringVar(&opts.manifest, "image-manifest", "", "manifest.json holding the Kata guest's measurements, in the form `c8s ta config new` reads")
	f.IntSliceVar(&opts.vcpus, "vcpus", nil, "SEV-SNP only: a vCPU count the guest may boot with, one pin entry each; repeatable")
	f.StringVar(&opts.genpolicy, "genpolicy", "genpolicy", "the genpolicy binary of the cluster's Kata release")
	f.StringVar(&opts.genpolicyDefaults, "genpolicy-defaults", "/opt/kata/share/defaults/kata-containers", "directory holding that release's rules.rego and genpolicy-settings.json")
	f.StringVar(&opts.taskDir, "containerd-task-dir", kataguest.DefaultTaskDir, "the cluster's containerd task directory; RKE2 and K3s keep it under /run/k3s/containerd")
	f.BoolVar(&opts.logs, "allow-logs", false, "let the host read the containers' output, which `kubectl logs` needs")
	cmdsutil.RequireFlags(cmd, "out", "config", "image", "namespace", "platform", "image-manifest")
	return cmd
}

// writeKata renders every output before it creates anything, so a refused
// input leaves no half-built directory to launch from.
func writeKata(ctx context.Context, opts kataOptions) error {
	family, err := taconfig.ParsePlatform(opts.platform)
	if err != nil {
		return fmt.Errorf("--platform: %w", err)
	}
	config, err := readInput("config", opts.config)
	if err != nil {
		return err
	}
	pod := kataguest.Pod{Name: opts.podName, Namespace: opts.namespace, RuntimeClass: opts.runtimeClass, Image: opts.image}
	if pod.RuntimeClass == "" {
		pod.RuntimeClass = "kata-qemu-tdx"
		if family == teetypes.FamilySNP {
			pod.RuntimeClass = "kata-qemu-snp"
		}
	}
	raw, err := generatePolicy(ctx, opts, pod)
	if err != nil {
		return err
	}
	policy, err := kataguest.TunePolicy(raw, pod.Image, opts.taskDir, opts.logs)
	if err != nil {
		return err
	}
	document, err := kataguest.Document(config, []byte(policy), family)
	if err != nil {
		return err
	}
	// Held to what the Trust Authority holds it to at start: it parses, and
	// its seed carries no component sets, which only an operator writes.
	parsed, err := taconfig.ParseForFamily(document, family)
	if err != nil {
		return fmt.Errorf("--config: %w", err)
	}
	if parsed.Workloads != nil && len(parsed.Workloads.Components) > 0 {
		return errors.New("--config: its allowlist seed has a components section, which a Trust Authority refuses to start from")
	}
	manifest, err := pod.Manifest(document)
	if err != nil {
		return err
	}
	configMap, err := pod.ConfigMap(document)
	if err != nil {
		return err
	}
	pin, err := taconfig.KataPin(opts.manifest, family, opts.vcpus, document)
	if err != nil {
		return err
	}
	// One copy of the document per entry: several vCPU counts multiply it.
	if len(pin) > maxPin {
		return fmt.Errorf("the pin is %d bytes, over the %d that fit a ConfigMap beside the Trust Authority's address: use fewer --vcpus or a smaller configuration", len(pin), maxPin)
	}
	return fileutil.WriteNewDir(opts.dir, 0o755, []fileutil.NewFile{
		{Name: kataPodFile, Data: manifest, Mode: 0o644},
		{Name: kataConfigMapFile, Data: configMap, Mode: 0o644},
		{Name: kataDocumentFile, Data: document, Mode: 0o644},
		{Name: kataPolicyFile, Data: []byte(policy), Mode: 0o644},
		{Name: taconfig.PinFile, Data: pin, Mode: 0o644},
	})
}

// generatePolicy runs genpolicy on the pod, with the release's rules and its
// settings matched to the cluster, and returns the raw policy. The policy
// does not depend on what the ConfigMap holds, so the document, which does
// not exist until the policy does, is stood in for.
func generatePolicy(ctx context.Context, opts kataOptions, pod kataguest.Pod) (string, error) {
	settings, err := readInput("genpolicy-defaults", filepath.Join(opts.genpolicyDefaults, "genpolicy-settings.json"))
	if err != nil {
		return "", err
	}
	if settings, err = kataguest.TuneSettings(settings, opts.taskDir, opts.logs); err != nil {
		return "", err
	}
	manifest, err := pod.Manifest(nil)
	if err != nil {
		return "", err
	}
	configMap, err := pod.ConfigMap([]byte("placeholder"))
	if err != nil {
		return "", err
	}
	work, err := os.MkdirTemp("", "c8s-kata-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	inputs := map[string][]byte{"pod.yaml": manifest, "configmap.yaml": configMap, "settings.json": settings}
	for name, data := range inputs {
		if err := os.WriteFile(filepath.Join(work, name), data, 0o600); err != nil {
			return "", err
		}
	}
	run := exec.CommandContext(ctx, opts.genpolicy, "--raw-out",
		"--yaml-file", filepath.Join(work, "pod.yaml"),
		"--config-file", filepath.Join(work, "configmap.yaml"),
		"--rego-rules-path", filepath.Join(opts.genpolicyDefaults, "rules.rego"),
		"--json-settings-path", filepath.Join(work, "settings.json"))
	var stdout, stderr bytes.Buffer
	run.Stdout, run.Stderr = &stdout, &stderr
	if err := run.Run(); err != nil {
		return "", fmt.Errorf("--genpolicy %s: %w: %s", opts.genpolicy, err, bytes.TrimSpace(stderr.Bytes()))
	}
	if stdout.Len() == 0 {
		return "", errors.New("--genpolicy wrote no policy")
	}
	return stdout.String(), nil
}
