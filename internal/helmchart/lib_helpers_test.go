package helmchart

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// renderLibFixture renders a temporary chart depending on c8s-lib with the given template body.
func renderLibFixture(t *testing.T, templateBody string, args ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	chartYAML := "apiVersion: v2\nname: lib-fixture\nversion: 0.1.0\ndependencies:\n  - name: c8s-lib\n    version: 0.1.0\n"
	if err := os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte(chartYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "charts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(chartsDir, "lib"), filepath.Join(dir, "charts", "c8s-lib")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "templates"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "templates", "out.yaml"), []byte(templateBody), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdArgs := append([]string{"template", "c8s", dir, "--namespace", "c8s-system", "--kube-version", "1.30.0"}, args...)
	out, err := helmOutput(exec.Command("helm", cmdArgs...))
	return string(out), err
}

func TestLibRouterManifestsRejectEmptyPublicPorts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		template string
		wantErr  string
	}{
		{
			name:     "router.service",
			template: `{{- define "router.publicPorts" -}}[]{{- end -}}{{ include "router.service" . }}`,
			wantErr:  "router.service requires at least one entry in router.publicPorts",
		},
		{
			name:     "router.ingressPolicy",
			template: `{{- define "router.publicPorts" -}}[]{{- end -}}{{ include "router.ingressPolicy" . }}`,
			wantErr:  "router.ingressPolicy requires at least one entry in router.publicPorts",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := renderLibFixture(t, tc.template)
			if err == nil || !strings.Contains(out, tc.wantErr) {
				t.Fatalf("%s with empty ports: err=%v, want %q\n%s", tc.name, err, tc.wantErr, out)
			}
		})
	}
}

func TestLibHardenedSecurityContextRejectsInvalidIDs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		template string
		wantErr  string
	}{
		{
			name:     "missing runAsUser",
			template: `{{ include "c8s.hardenedSecurityContext" (dict "runAsGroup" 1337) }}`,
			wantErr:  "c8s.hardenedSecurityContext requires positive integer runAsUser",
		},
		{
			name:     "zero runAsUser",
			template: `{{ include "c8s.hardenedSecurityContext" (dict "runAsUser" 0 "runAsGroup" 1337) }}`,
			wantErr:  "c8s.hardenedSecurityContext requires positive integer runAsUser",
		},
		{
			name:     "non-numeric runAsGroup",
			template: `{{ include "c8s.hardenedSecurityContext" (dict "runAsUser" 1337 "runAsGroup" "root") }}`,
			wantErr:  "c8s.hardenedSecurityContext requires positive integer runAsGroup",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := renderLibFixture(t, tc.template)
			if err == nil || !strings.Contains(out, tc.wantErr) {
				t.Fatalf("%s: err=%v, want %q\n%s", tc.name, err, tc.wantErr, out)
			}
		})
	}
}

func TestLibAttestationApiImageNamesValuePathOnMissingRef(t *testing.T) {
	t.Parallel()
	out, err := renderLibFixture(t,
		`{{ include "c8s.attestationApiImage" . }}`,
		"--set", "attestationApi.image.repository=ghcr.io/confidential-dot-ai/attestation-api",
	)
	want := "attestationApi.image.tag or attestationApi.image.digest is required"
	if err == nil || !strings.Contains(out, want) {
		t.Fatalf("missing attestationApi.image ref: err=%v, want %q\n%s", err, want, out)
	}
}

func TestLibVolumedHelpersRejectInvalidInputs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		template string
		wantErr  string
	}{
		{
			name:     "empty args",
			template: `{{ include "c8s.volumedContainer" (dict "root" . "args" list) }}`,
			wantErr:  "c8s.volumedContainer requires a non-empty string list in args",
		},
		{
			name:     "non-string arg",
			template: `{{ include "c8s.volumedContainer" (dict "root" . "args" (list "--max-mounts" 64)) }}`,
			wantErr:  "c8s.volumedContainer args must be strings",
		},
		{
			name:     "blank resources",
			template: `{{ include "c8s.volumedContainer" (dict "root" . "args" (list "--state-dir=/var/lib/c8s/volumed") "resources" "   ") }}`,
			wantErr:  "c8s.volumedContainer resources must be a non-empty YAML string",
		},
		{
			name:     "invalid socketDirType",
			template: `{{ include "c8s.volumedVolumes" (dict "root" . "socketDirType" "Socket") }}`,
			wantErr:  "c8s.volumedVolumes socketDirType must be Directory or DirectoryOrCreate",
		},
		{
			name:     "non-string socketDirType",
			template: `{{ include "c8s.volumedVolumes" (dict "root" . "socketDirType" 65) }}`,
			wantErr:  "got int (65)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := renderLibFixture(t, tc.template)
			if err == nil || !strings.Contains(out, tc.wantErr) {
				t.Fatalf("%s: err=%v, want %q\n%s", tc.name, err, tc.wantErr, out)
			}
		})
	}
}

func TestVolumedLaneSpecificResourcesAndSocketDirType(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		render         func(t *testing.T, args ...string) (string, error)
		args           []string
		wantResources  bool
		wantSocketType corev1.HostPathType
	}{
		{
			name:           "cloud",
			render:         helmTemplate,
			args:           []string{"--set", "volumed.enabled=true"},
			wantResources:  true,
			wantSocketType: corev1.HostPathDirectoryOrCreate,
		},
		{
			name:           "worker",
			render:         helmTemplateWorker,
			wantResources:  false,
			wantSocketType: corev1.HostPathDirectory,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := tc.render(t, tc.args...)
			if err != nil {
				t.Fatalf("helm template: %v\n%s", err, out)
			}
			pod := renderedDaemonSet(t, out, "c8s-volumed").Spec.Template.Spec
			if len(pod.Containers) != 1 {
				t.Fatalf("volumed containers = %d, want 1", len(pod.Containers))
			}
			res := pod.Containers[0].Resources
			hasResources := len(res.Requests) > 0 && len(res.Limits) > 0
			if hasResources != tc.wantResources {
				t.Errorf("volumed hasResources = %v (requests=%v limits=%v), want %v", hasResources, res.Requests, res.Limits, tc.wantResources)
			}
			var gotType corev1.HostPathType
			for _, v := range pod.Volumes {
				if v.Name == "inventory-socket-dir" && v.HostPath != nil && v.HostPath.Type != nil {
					gotType = *v.HostPath.Type
				}
			}
			if gotType != tc.wantSocketType {
				t.Errorf("inventory-socket-dir hostPath.type = %q, want %q", gotType, tc.wantSocketType)
			}
		})
	}
}
