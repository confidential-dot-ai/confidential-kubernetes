package workflows

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestManualPublicationSourceGuard(t *testing.T) {
	var doc struct {
		Jobs map[string]struct {
			Needs yaml.Node
			If    string
			Steps []workflowStep
		}
	}
	readYAML(t, "../../.github/workflows/c8s-image-manual.yml", &doc)
	build := doc.Jobs["build-and-push"]
	if !needsJob(build.Needs, "verify-source") || build.If != "" {
		t.Fatal("guest publication must require successful source verification")
	}
	guard := doc.Jobs["verify-source"].Steps[0]
	if guard.Env["EXPECTED_SHA"] != "${{ inputs.expected_sha }}" || guard.Env["SOURCE_SHA"] != "${{ github.sha }}" || guard.Env["C8S_REF"] != "${{ inputs.c8s_ref }}" {
		t.Fatal("source verification must compare the request to the dispatched revision")
	}
	sha := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, expected, source, component string
		pass                              bool
	}{
		{"exact", sha, sha, sha[:7], true},
		{"branch moved", sha, strings.Repeat("b", 40), sha[:7], false},
		{"wrong components", sha, sha, "bbbbbbb", false},
		{"short expectation", sha[:7], sha, sha[:7], false},
		{"ordinary manual build", "", sha, "bbbbbbb", true},
		{"triggering commit", "", sha, "", true},
		{"embedded newline", "", sha, "bbbbbbb\nTAG_REF=v1.2.3", false},
		{"comma", "", sha, "bbbbbbb,v1.2.3", false},
		{"eight characters", "", sha, "bbbbbbbb", false},
		{"uppercase", "", sha, "BBBBBBB", false},
		{"release tag", "", sha, "v0.110.0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "bash", "-c", guard.Run)
			cmd.Env = append(os.Environ(), "EXPECTED_SHA="+tc.expected, "SOURCE_SHA="+tc.source, "C8S_REF="+tc.component)
			if got := cmd.Run() == nil; got != tc.pass {
				t.Fatalf("source check passed=%v, want %v", got, tc.pass)
			}
		})
	}
}

func TestImageTagRefInput(t *testing.T) {
	var step workflowStep
	for _, candidate := range readWorkflow(t, "c8s-image.yml").Jobs["build-and-push"].Steps {
		if candidate.Name == "Set image ref, variant, TEE and tag ref" {
			step = candidate
		}
	}
	if step.Env["C8S_REF_INPUT"] != "${{ inputs.c8s_ref }}" {
		t.Fatal("the tag ref step must read c8s_ref through its environment")
	}
	for _, tc := range []struct {
		name, ref, want string
	}{
		{"triggering commit", "", "TAG_REF=sha-aaaaaaa"},
		{"short SHA", "bbbbbbb", "TAG_REF=sha-bbbbbbb"},
		{"full SHA", strings.Repeat("b", 40), "TAG_REF=sha-" + strings.Repeat("b", 40)},
		{"embedded newline", "bbbbbbb\nTAG_REF=v1.2.3", ""},
		{"comma", "bbbbbbb,v1.2.3", ""},
		{"uppercase", "BBBBBBB", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := filepath.Join(t.TempDir(), "env")
			cmd := exec.CommandContext(t.Context(), "bash", "-c", step.Run)
			cmd.Env = append(os.Environ(), "GITHUB_ENV="+env, "REGISTRY=ghcr.io", "PLATFORM=tdx",
				"HEAD_SHA="+strings.Repeat("a", 40), "C8S_REF_INPUT="+tc.ref)
			passed := cmd.Run() == nil
			if passed != (tc.want != "") {
				t.Fatalf("tag ref step passed=%v, want %v", passed, tc.want != "")
			}
			written, err := os.ReadFile(env)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			var refs []string
			for line := range strings.Lines(string(written)) {
				if strings.HasPrefix(line, "TAG_REF=") {
					refs = append(refs, strings.TrimSuffix(line, "\n"))
				}
			}
			if tc.want == "" && len(written) > 0 {
				t.Fatalf("rejected ref wrote %q to GITHUB_ENV", written)
			}
			if tc.want != "" && (len(refs) != 1 || refs[0] != tc.want) {
				t.Fatalf("TAG_REF lines = %q, want [%q]", refs, tc.want)
			}
		})
	}
}

// needsJob reports whether a GitHub Actions needs value, in scalar or list
// form, names job. Any other shape fails closed.
func needsJob(needs yaml.Node, job string) bool {
	isJob := func(node *yaml.Node) bool {
		return node.Kind == yaml.ScalarNode && node.Value == job
	}
	switch needs.Kind {
	case yaml.ScalarNode:
		return isJob(&needs)
	case yaml.SequenceNode:
		return slices.ContainsFunc(needs.Content, isJob)
	default:
		return false
	}
}

func TestNeedsJob(t *testing.T) {
	for _, tc := range []struct {
		name, needs string
		want        bool
	}{
		{"scalar", "needs: changes", true},
		{"list", "needs: [verify-source, changes]", true},
		{"block list", "needs:\n  - changes", true},
		{"scalar other job", "needs: images", false},
		{"list without job", "needs: [images, retag-unchanged]", false},
		{"empty list", "needs: []", false},
		{"absent", "if: true", false},
		{"null", "needs: null", false},
		{"mapping", "needs: {changes: true}", false},
		{"nested list", "needs: [[changes]]", false},
		{"substring", "needs: changes-extra", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var job struct{ Needs yaml.Node }
			if err := yaml.Unmarshal([]byte(tc.needs), &job); err != nil {
				t.Fatal(err)
			}
			if got := needsJob(job.Needs, "changes"); got != tc.want {
				t.Errorf("needsJob(%q, changes) = %v, want %v", tc.needs, got, tc.want)
			}
		})
	}
}

func TestComponentPublicationSourceGuard(t *testing.T) {
	var doc struct {
		Jobs map[string]struct {
			Needs yaml.Node
			If    string
			Steps []workflowStep
		}
	}
	readYAML(t, "../../.github/workflows/docker.yml", &doc)
	changes := doc.Jobs["changes"]
	if !needsJob(changes.Needs, "verify-source") || changes.If != "" {
		t.Fatal("component detection must require successful source verification")
	}
	for _, job := range []string{"images", "retag-unchanged", "release-tag", "result"} {
		if !needsJob(doc.Jobs[job].Needs, "changes") {
			t.Fatalf("%s must depend on changes", job)
		}
		if strings.Contains(doc.Jobs[job].If, "always()") && job != "result" && !strings.Contains(doc.Jobs[job].If, "needs.changes.result == 'success'") {
			t.Fatalf("%s must reject skipped source verification", job)
		}
	}
	if !strings.Contains(doc.Jobs["result"].Steps[0].If, "needs.changes.result != 'success'") {
		t.Fatal("result must fail when source verification skips changes")
	}
	guard := doc.Jobs["verify-source"].Steps[0]
	if guard.Env["EXPECTED_SHA"] != "${{ inputs.expected_sha }}" || guard.Env["SOURCE_SHA"] != "${{ github.sha }}" {
		t.Fatal("source verification must compare the request to the dispatched revision")
	}
	sha := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, expected, source string
		pass                   bool
	}{
		{"exact", sha, sha, true},
		{"branch moved", sha, strings.Repeat("b", 40), false},
		{"short expectation", sha[:7], sha, false},
		{"ordinary manual or automatic build", "", sha, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "bash", "-c", guard.Run)
			cmd.Env = append(os.Environ(), "EXPECTED_SHA="+tc.expected, "SOURCE_SHA="+tc.source)
			if got := cmd.Run() == nil; got != tc.pass {
				t.Fatalf("source check passed=%v, want %v", got, tc.pass)
			}
		})
	}
}
