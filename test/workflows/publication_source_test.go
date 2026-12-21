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

func TestSingleJobWorkflowsPreserveRequiredCheckNames(t *testing.T) {
	cases := []struct {
		file      string
		jobID     string
		checkName string
	}{
		{
			file:      "grype.yml",
			jobID:     "result",
			checkName: "Scan for vulnerabilities result",
		},
		{
			file:      "govulncheck.yml",
			jobID:     "result",
			checkName: "govulncheck result",
		},
		{
			file:      "docs-install-parity.yml",
			jobID:     "result",
			checkName: "docs install parity result",
		},
		{
			file:      "pin-hygiene.yml",
			jobID:     "result",
			checkName: "pin hygiene result",
		},
		{
			file:      "actionlint.yml",
			jobID:     "lint",
			checkName: "Lint workflows",
		},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			var doc struct {
				Jobs map[string]struct {
					Name  string
					Steps []workflowStep
				}
			}
			readYAML(t, filepath.Join("../../.github/workflows", tc.file), &doc)
			if len(doc.Jobs) != 1 {
				t.Fatalf("%s has %d jobs, want 1", tc.file, len(doc.Jobs))
			}
			job, ok := doc.Jobs[tc.jobID]
			if !ok {
				t.Fatalf("%s missing job %q", tc.file, tc.jobID)
			}
			if job.Name != tc.checkName {
				t.Fatalf("%s job %q name = %q, want %q", tc.file, tc.jobID, job.Name, tc.checkName)
			}
		})
	}
}

func TestDockerTDXPublishingAndGrypeOverlapInvariants(t *testing.T) {
	var doc struct {
		Jobs map[string]struct {
			RunsOn string `yaml:"runs-on"`
			Steps  []workflowStep
		}
	}
	readYAML(t, "../../.github/workflows/docker.yml", &doc)

	images := doc.Jobs["images"]
	if !strings.Contains(images.RunsOn, "'cloud-tdx'") || !strings.Contains(images.RunsOn, "merge_group") {
		t.Fatalf("docker.yml images runs-on = %q, must keep cloud-tdx for publishing and hosted runner for merge_group", images.RunsOn)
	}
	var checkedTDX, overlappedGrype bool
	for _, step := range images.Steps {
		if strings.Contains(step.Run, "/dev/tdx_guest") {
			checkedTDX = true
		}
		if strings.Contains(step.Run, "db update") && strings.Contains(step.Run, "make build-c8s") {
			dbIdx := strings.Index(step.Run, "db update")
			buildIdx := strings.Index(step.Run, "make build-c8s")
			if dbIdx < buildIdx {
				overlappedGrype = true
			}
		}
	}
	if !checkedTDX {
		t.Fatal("docker.yml images must verify /dev/tdx_guest on publishing runs")
	}
	if !overlappedGrype {
		t.Fatal("docker.yml images must start grype db update before make build-c8s")
	}

	changes := doc.Jobs["changes"]
	var foundFilter, foundPassed bool
	for _, step := range changes.Steps {
		if step.ID == "filter" {
			foundFilter = true
			if !strings.Contains(step.If, "pull_request") {
				t.Errorf("docker.yml filter step should skip on pull_request: if=%q", step.If)
			}
		}
		if step.ID == "passed" {
			foundPassed = true
			if step.If != "github.event_name == 'merge_group'" {
				t.Errorf("docker.yml queue-passed should run only on merge_group: if=%q", step.If)
			}
		}
	}
	if !foundFilter || !foundPassed {
		t.Fatalf("docker.yml changes missing expected steps (filter=%v, passed=%v)", foundFilter, foundPassed)
	}
}

func TestSemVerReleaseSingleImageJobInvariants(t *testing.T) {
	var doc struct {
		Jobs map[string]struct {
			Strategy    yaml.Node
			Environment struct {
				Name string
			}
			Steps []workflowStep
		}
	}
	readYAML(t, "../../.github/workflows/semver-tag.yml", &doc)

	images := doc.Jobs["images"]
	if !images.Strategy.IsZero() {
		t.Fatal("semver-tag.yml images must run as one job without a matrix")
	}
	var imagesGateCache, cliGateCache, uploadedAllDigests, kataChecks bool
	for _, step := range images.Steps {
		if step.Uses == "./.github/actions/setup-go-c8s" && step.With["build-cache"] == "gate" {
			imagesGateCache = true
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") &&
			step.With["name"] == "release-digest-all-${{ inputs.target-sha }}" &&
			step.With["path"] == "release-digest/*.tsv" {
			uploadedAllDigests = true
		}
		if strings.Contains(step.Run, "$image:load-check") && strings.Contains(step.Run, "@$kata_digest") {
			kataChecks = true
		}
	}
	for _, step := range doc.Jobs["cli"].Steps {
		if step.Uses == "./.github/actions/setup-go-c8s" && step.With["build-cache"] == "gate" {
			cliGateCache = true
		}
	}
	if !imagesGateCache || !cliGateCache {
		t.Fatalf("semver-tag.yml must use build-cache: gate in images (%v) and cli (%v)", imagesGateCache, cliGateCache)
	}
	if !uploadedAllDigests {
		t.Fatal("semver-tag.yml images must upload release-digest-all-${{ inputs.target-sha }} containing release-digest/*.tsv")
	}
	if !kataChecks {
		t.Fatal("semver-tag.yml images must load-check ta-kata before push and on the staged digest")
	}
	for _, job := range []string{"publish", "sign"} {
		if doc.Jobs[job].Environment.Name != "release" {
			t.Errorf("semver-tag.yml %s environment = %q, want release", job, doc.Jobs[job].Environment.Name)
		}
	}
}

func TestGrypeAndGovulncheckDropRedundantCaches(t *testing.T) {
	for _, step := range readWorkflow(t, "grype.yml").Jobs["result"].Steps {
		if step.Uses == "./.github/actions/setup-go-c8s" {
			t.Fatal("grype.yml must not call setup-go-c8s")
		}
	}
	var usesSetupGoNone, usesWork bool
	for _, step := range readWorkflow(t, "govulncheck.yml").Jobs["result"].Steps {
		if strings.HasPrefix(step.Uses, "golang/govulncheck-action@") {
			t.Fatal("govulncheck.yml must not use golang/govulncheck-action")
		}
		if step.Uses == "./.github/actions/setup-go-c8s" && step.With["build-cache"] == "none" {
			usesSetupGoNone = true
		}
		if strings.Contains(step.Run, `"$bin" work`) {
			usesWork = true
		}
	}
	if !usesSetupGoNone || !usesWork {
		t.Fatalf("govulncheck.yml must use setup-go-c8s (build-cache: none) (%v) and scan work (%v)", usesSetupGoNone, usesWork)
	}
}
