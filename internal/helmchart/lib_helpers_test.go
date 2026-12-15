package helmchart

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
