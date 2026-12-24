package workflows

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestCoverageGateMeasuresGoExecution(t *testing.T) {
	script, err := filepath.Abs("../../scripts/coverage-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Go tracks this read so script-only changes invalidate cached test results.
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOWORK", "auto")
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOSUMDB", "off")
	for _, name := range []string{"coverage includes test-only callers and untested code", "production test fails", "invalid module", "package discovery fails"} {
		t.Run(name, func(t *testing.T) {
			fixture := t.TempDir()
			files := map[string]string{
				"go.mod":              "module fixture.invalid/coverage\n\ngo 1.22\n",
				"go.work":             "go 1.22\nuse (\n .\n ./other-module\n)\n",
				"other-module/go.mod": "module fixture.invalid/other\n\ngo 1.22\n",
				"production/value.go": `package production
func Direct() int { return 1 }
func ViaHarness() int { return 2 }
`,
				"production/value_test.go": `package production
import "testing"
func TestDirect(t *testing.T) { if Direct() != 1 { t.Fatal("wrong result") } }
`,
				"test/goharness/value_test.go": `package goharness
import (
    "testing"
    "fixture.invalid/coverage/production"
)
func TestViaHarness(t *testing.T) { if production.ViaHarness() != 2 { t.Fatal("wrong result") } }
`,
				"untested/value.go": `package untested
func First() int { return 3 }
func Second() int { return 4 }
`,
				"test/workflows/fail_test.go": `package workflows
import "testing"
func TestWorkflow(t *testing.T) { t.Fatal("workflow harness intentionally fails") }
`,
			}
			switch name {
			case "production test fails":
				files["production/fail_test.go"] = "package production\nimport \"testing\"\nfunc TestFailure(t *testing.T) { t.Fatal(\"production failure sentinel\") }\n"
			case "invalid module":
				files["go.mod"] = "module fixture.invalid/coverage\n\ngo invalid\n"
			case "package discovery fails":
				files["broken/first.go"] = "package first\n"
				files["broken/second.go"] = "package second\n"
			}
			for path, contents := range files {
				path = filepath.Join(fixture, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			profile := filepath.Join(fixture, "coverage output.out")
			cmd := exec.CommandContext(ctx, "bash", "-c", string(body), script, "run", profile)
			cmd.Dir = fixture
			log, err := cmd.CombinedOutput()
			if name != "coverage includes test-only callers and untested code" {
				if err == nil {
					t.Fatalf("coverage suppressed a Go failure: %s", log)
				}
				if name == "production test fails" && !strings.Contains(string(log), "production failure sentinel") {
					t.Fatalf("coverage failed before reaching the production test: %s", log)
				}
				return
			}
			if err != nil {
				t.Fatalf("coverage executed the unrelated workflow harness: %v\n%s", err, log)
			}
			raw, err := os.ReadFile(profile)
			if err != nil {
				t.Fatal(err)
			}
			blocks := make(map[string]int)
			coveredBlocks := make(map[string]bool)
			for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n")[1:] {
				fields := strings.Fields(line)
				if len(fields) != 3 {
					t.Fatalf("invalid coverage record: %q", line)
				}
				count, err := strconv.Atoi(fields[1])
				if err != nil {
					t.Fatal(err)
				}
				blocks[fields[0]] = count
				if fields[2] != "0" {
					coveredBlocks[fields[0]] = true
				}
			}
			// -coverpkg emits the same blocks from multiple test binaries.
			// Union their covered blocks, just as the production total does.
			var statements, covered, untested int
			for block, count := range blocks {
				statements += count
				if coveredBlocks[block] {
					covered += count
				}
				if strings.HasPrefix(block, "fixture.invalid/coverage/untested/") {
					untested += count
					if coveredBlocks[block] {
						t.Fatalf("untested production code was reported covered: %q", block)
					}
				}
			}
			// Direct and ViaHarness must both count; two untested statements
			// remain in the denominator despite having no importing tests.
			if statements != 4 || covered != 2 || untested != 2 {
				t.Fatalf("wrong coverage scope: statements=%d covered=%d untested=%d\n%s", statements, covered, untested, raw)
			}
			cmd = exec.CommandContext(ctx, "go", "test", "./test/workflows", "-count=1")
			cmd.Dir = fixture
			log, err = cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(log), "workflow harness intentionally fails") {
				t.Fatalf("fixture workflow harness should still fail a normal test run: err=%v log=%s", err, log)
			}
		})
	}
}

func TestKernelCoverageMergesProfilesAndPropagatesFailure(t *testing.T) {
	script, err := filepath.Abs("../../scripts/coverage-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	const header = "mode: set\n"
	const blocks = "fixture/a.go:1.1,1.2 1 0\nfixture/a.go:2.1,2.2 1 1\nfixture/a.go:3.1,3.2 1 0\nfixture/untested.go:1.1,1.2 1 0\n"
	for _, name := range []string{"older base without harness", "kernel failure", "no profile", "no fs-verity profile", "merged profiles"} {
		t.Run(name, func(t *testing.T) {
			fixture := t.TempDir()
			files := map[string]string{
				"head.out": header + blocks,
				"fs.out":   header + "fixture/a.go:1.1,1.2 1 1\nfixture/a.go:2.1,2.2 1 0\n",
				"dm.out":   header + "fixture/a.go:1.1,1.2 1 0\nfixture/a.go:3.1,3.2 1 1\nfixture/untested.go:1.1,1.2 1 0\n",
				"bin/go":   "#!/bin/sh\nprintf '%s\\n' \"$@\" > build.args\n",
				"bin/sudo": `#!/bin/sh
if [ "$C8S_TEST_KERNEL_FAIL" = yes ]; then
 echo "kernel failure sentinel" >&2
 exit 17
fi
[ "$1" = -n ] && shift
exec "$@"
`,
				// The script's own harness takes the coverage directory.
				"head/scripts/coverage-gate.sh": string(body),
				"head/images/node-guest/tests/mount-verity-test.sh": `cp fs.out "$2/fs-verity.out"
cp dm.out "$2/dm-verity.out"
`,
			}
			switch name {
			case "no profile":
				files["head/images/node-guest/tests/mount-verity-test.sh"] = "exit 0\n"
			case "no fs-verity profile":
				files["head/images/node-guest/tests/mount-verity-test.sh"] = `cp dm.out "$2/dm-verity.out"` + "\n"
			}
			if name != "older base without harness" {
				// The checked-out base revision's harness takes one argument.
				files["images/node-guest/tests/mount-verity-test.sh"] = "[ $# = 1 ] || { echo 'usage: one-argument harness' >&2; exit 1; }\n"
			}
			for path, contents := range files {
				full := filepath.Join(fixture, path)
				if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(contents), 0755); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", filepath.Join(fixture, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("C8S_TEST_KERNEL_FAIL", "no")
			if name == "kernel failure" {
				t.Setenv("C8S_TEST_KERNEL_FAIL", "yes")
			}
			cmd := exec.CommandContext(t.Context(), "bash", "-c", string(body), filepath.Join(fixture, "head/scripts/coverage-gate.sh"), "kernel", "head.out")
			cmd.Dir = fixture
			log, err := cmd.CombinedOutput()
			raw, readErr := os.ReadFile(filepath.Join(fixture, "head.out"))
			if readErr != nil {
				t.Fatal(readErr)
			}
			if name == "kernel failure" {
				if err == nil || !strings.Contains(string(log), "kernel failure sentinel") {
					t.Fatalf("lost kernel failure: %v\n%s", err, log)
				}
				if string(raw) != header+blocks {
					t.Fatal("failed kernel run changed coverage")
				}
				return
			}
			if name == "no profile" || name == "no fs-verity profile" {
				if err == nil || !strings.Contains(string(log), "kernel harness produced no fs-verity profile") {
					t.Fatalf("accepted a kernel run without every profile: %v\n%s", err, log)
				}
				if string(raw) != header+blocks {
					t.Fatal("incomplete kernel run changed coverage")
				}
				return
			}
			if err != nil {
				t.Fatalf("kernel coverage: %v\n%s", err, log)
			}
			if name == "older base without harness" {
				if string(raw) != header+blocks {
					t.Fatal("invented coverage for old base")
				}
				if _, err := os.Stat(filepath.Join(fixture, "build.args")); !os.IsNotExist(err) {
					t.Fatal("built absent kernel harness")
				}
				return
			}
			args, err := os.ReadFile(filepath.Join(fixture, "build.args"))
			if err != nil || !strings.Contains(string(args), "-coverpkg=./...") {
				t.Fatalf("kernel binary not instrumented across production packages: %s %v", args, err)
			}
			if strings.Count(string(raw), "mode: set") != 1 {
				t.Fatal("merged profile has multiple headers")
			}
			cmd = exec.CommandContext(t.Context(), "bash", "-c", string(body), script, "total", "head.out")
			cmd.Dir = fixture
			total, err := cmd.CombinedOutput()
			// Three of four distinct statements ran. Duplicate uncovered records must
			// not erase ordinary coverage, and untested production stays in the total.
			if err != nil || strings.TrimSpace(string(total)) != "75.00" {
				t.Fatalf("wrong profile union: %q %v", total, err)
			}
		})
	}
}

func TestCIWorkflowGuardsAndTeeParity(t *testing.T) {
	ci := readWorkflow(t, "ci.yml")

	// Coverage must install nftables/erofs-utils/iptables/verity tools before
	// measuring ordinary coverage so those tests do not silently skip.
	covSteps := ci.Jobs["coverage"].Steps
	installIdx, measureIdx := -1, -1
	var queueBaselineRun string
	for i, step := range covSteps {
		if step.ID == "queue-baseline" {
			queueBaselineRun = step.Run
		}
		if strings.Contains(step.Run, "apt-get install") {
			installIdx = i
			for _, pkg := range []string{"cryptsetup-bin", "e2fsprogs", "erofs-utils", "iptables", "nftables"} {
				if !strings.Contains(step.Run, pkg) {
					t.Errorf("ci.yml coverage tool install misses %s", pkg)
				}
			}
		}
		if strings.Contains(step.Run, "./scripts/coverage-gate.sh run") {
			measureIdx = i
		}
	}
	if installIdx < 0 || measureIdx < 0 || installIdx > measureIdx {
		t.Fatalf("ci.yml coverage must install tools before Measure coverage (install=%d, measure=%d)", installIdx, measureIdx)
	}
	for _, invariant := range []string{"merge_group", "gh-readonly-queue/", ".tree.sha", "coverage-total.txt"} {
		if !strings.Contains(queueBaselineRun, invariant) {
			t.Errorf("ci.yml coverage queue-baseline step missing trust/validation invariant %q", invariant)
		}
	}

	// Build & Test restores deterministic mtimes before make test and prunes
	// Go 1.27 -a/-d cache entries by entry dir rather than inner files.
	testSteps := ci.Jobs["test"].Steps
	mtimesIdx, runTestIdx := -1, -1
	var pruneRun string
	for i, step := range testSteps {
		if strings.Contains(step.Run, "restore-git-mtimes.py") {
			mtimesIdx = i
		}
		if strings.Contains(step.Run, "make test") {
			runTestIdx = i
		}
		if strings.Contains(step.Name, "Drop build cache entries") {
			pruneRun = step.Run
		}
	}
	if mtimesIdx < 0 || runTestIdx < 0 || mtimesIdx > runTestIdx {
		t.Fatalf("ci.yml test must restore git mtimes before make test (mtimes=%d, test=%d)", mtimesIdx, runTestIdx)
	}
	if !strings.Contains(pruneRun, "-maxdepth 2") || !strings.Contains(pruneRun, "*-d") {
		t.Errorf("ci.yml Go build cache drop step must prune -maxdepth 2 *-a/*-d entries: %s", pruneRun)
	}

	// CRD filter must watch go.mod and go.sum for k8s.io/apimachinery schema bumps.
	foundCRD := false
	for _, step := range ci.Jobs["changes"].Steps {
		if step.ID == "crd" {
			foundCRD = true
			for _, f := range []string{`"go.mod"`, `"go.sum"`} {
				if !strings.Contains(step.With["filters"], f) {
					t.Errorf("ci.yml crd filter misses %s", f)
				}
			}
		}
	}
	if !foundCRD {
		t.Fatal("ci.yml changes job missing step with id `crd`")
	}

	// actions/cache includes the configured path in its cache version hash, so
	// every restore and save of go-gate-build must use ~/.cache/go-build.
	gateCacheRefs := 0
	for jobName, job := range ci.Jobs {
		for _, step := range job.Steps {
			if strings.Contains(step.With["key"], "gate-build-cache-key") {
				gateCacheRefs++
				if step.With["path"] != "~/.cache/go-build" {
					t.Errorf("ci.yml %s step %q uses path %q for go-gate-build, want ~/.cache/go-build", jobName, step.Name, step.With["path"])
				}
			}
		}
	}
	if gateCacheRefs < 3 {
		t.Fatalf("expected >= 3 go-gate-build cache steps in ci.yml, found %d", gateCacheRefs)
	}

	// gate-build-cache's kind lookup key must stay aligned with setup-kind-harness.
	var kindAction struct {
		Runs struct {
			Steps []workflowStep
		}
	}
	readYAML(t, "../../.github/actions/setup-kind-harness/action.yml", &kindAction)
	var actionKindKey, ciKindKey string
	for _, step := range kindAction.Runs.Steps {
		if step.ID == "kind-cache" {
			actionKindKey = step.With["key"]
		}
	}
	for _, step := range ci.Jobs["gate-build-cache"].Steps {
		if step.ID == "lookup-kind" {
			ciKindKey = step.With["key"]
		}
	}
	if actionKindKey == "" || actionKindKey != ciKindKey {
		t.Errorf("ci.yml gate-build-cache lookup-kind key %q != setup-kind-harness key %q", ciKindKey, actionKindKey)
	}

	// ci-tee.yml checks the chosen TEE's guest device in every job and uses gate
	// cache for lint and coverage (matching ci.yml).
	ciTee := readWorkflow(t, "ci-tee.yml")
	for _, jobName := range []string{"lint", "test", "coverage"} {
		checksDevice := false
		buildCache := ""
		for _, step := range ciTee.Jobs[jobName].Steps {
			if strings.Contains(step.Run, `.github/scripts/check-tee-guest.sh "$TEE"`) && step.Env["TEE"] == "${{ inputs.tee }}" {
				checksDevice = true
			}
			if step.Uses == "./.github/actions/setup-go-c8s" {
				buildCache = step.With["build-cache"]
			}
		}
		if !checksDevice {
			t.Errorf("ci-tee.yml %s lost its check of the TEE guest device", jobName)
		}
		if (jobName == "lint" || jobName == "coverage") && buildCache != "gate" {
			t.Errorf("ci-tee.yml %s build-cache = %q, want %q", jobName, buildCache, "gate")
		}
	}
}

func TestCIIntegrationFiltersCoverShippedSources(t *testing.T) {
	ci := readWorkflow(t, "ci.yml")
	var raw string
	for _, step := range ci.Jobs["changes"].Steps {
		if step.ID == "it" {
			raw = step.With["filters"]
		}
	}
	if raw == "" {
		t.Fatal("ci.yml changes job has no paths-filter step with id `it`")
	}
	var byName map[string][]string
	if err := yaml.Unmarshal([]byte(raw), &byName); err != nil {
		t.Fatalf("parse ci.yml integration filters: %v", err)
	}
	var filters []changesFilter
	for _, name := range []string{"it_go", "it_common"} {
		globs, ok := byName[name]
		if !ok {
			t.Fatalf("ci.yml it step missing filter %q", name)
		}
		filter := changesFilter{name: name}
		for _, glob := range globs {
			pattern := regexp.MustCompile("^" + globRegexp(t, strings.TrimPrefix(glob, "!")) + "$")
			if strings.HasPrefix(glob, "!") {
				filter.negative = append(filter.negative, pattern)
			} else {
				filter.positive = append(filter.positive, pattern)
			}
		}
		filters = append(filters, filter)
	}
	for _, path := range shippedSources(t) {
		matched := false
		for _, filter := range filters {
			if filter.matches(path) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("%s is compiled into build/c8s but matches neither it_go nor it_common in ci.yml", path)
		}
	}
	for _, ignored := range []string{
		"internal/cmds/volumed/reconcile_test.go",
		"internal/cmds/ta/README.md",
		"internal/cmds/getcert/testdata/sample.pem",
	} {
		for _, filter := range filters {
			if filter.matches(ignored) {
				t.Errorf("%s matched ci.yml integration filter %q; test/doc/testdata edits should not trigger integration", ignored, filter.name)
			}
		}
	}
	// Verify every non-Go filter stays single-pattern under predicate-quantifier: every
	// and actually matches representative paths.
	samples := map[string][]string{
		"it_common":  {"charts/control-plane/values.yaml", "go.mod", "test/conformance/steps/go.mod", "test/conformance/steps/go.sum", "Makefile", ".github/workflows/ci.yml", ".github/scripts/keep-go-build-cache.sh"},
		"it_compose": {"test/integration/run.sh", "test/mock-ta/Dockerfile", ".github/scripts/install-compose.sh", ".github/scripts/fetch-release.sh", ".github/scripts/merge-group-own.sh"},
		"it_cluster": {"test/integration/cluster/run.sh", "test/mock-cloud/Dockerfile", ".github/actions/setup-kind-harness/action.yml", ".github/scripts/install-cluster-tools.sh", ".github/scripts/fetch-release.sh", ".github/scripts/merge-group-own.sh"},
	}
	for name, paths := range samples {
		globs, ok := byName[name]
		if !ok {
			t.Fatalf("ci.yml it step missing filter %q", name)
		}
		if len(globs) != 1 {
			t.Errorf("ci.yml %s has %d list items under predicate-quantifier: every, want 1 brace-expanded glob", name, len(globs))
		}
		pattern := regexp.MustCompile("^" + globRegexp(t, globs[0]) + "$")
		for _, p := range paths {
			if !pattern.MatchString(p) {
				t.Errorf("ci.yml %s filter did not match %s", name, p)
			}
		}
	}
}

// TestCheckTEEGuestNamesTheDevice runs the guest check against a directory
// that holds the guest devices the case names: a known TEE passes with its
// own device and names the one it found, any passes with either, a missing
// device fails naming what it looked for, and another name is refused.
func TestCheckTEEGuestNamesTheDevice(t *testing.T) {
	const script = "../../.github/scripts/check-tee-guest.sh"
	// Go tracks this read, so a change to the script reruns this test when it
	// is run alone (-run); a run of the whole package walks the checkout.
	if _, err := os.ReadFile(script); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tee     string
		present []string
		exit    int
		output  string // after the directory, which each case has its own
	}{
		{"tdx", []string{"tdx_guest"}, 0, "guest device: DEV/tdx_guest"},
		{"tdx", []string{"sev-guest"}, 1, "no DEV/tdx_guest"},
		{"sev-snp", []string{"sev-guest"}, 0, "guest device: DEV/sev-guest"},
		{"sev-snp", []string{"tdx_guest"}, 1, "no DEV/sev-guest"},
		{"any", []string{"tdx_guest"}, 0, "guest device: DEV/tdx_guest"},
		{"any", []string{"sev-guest"}, 0, "guest device: DEV/sev-guest"},
		{"any", nil, 1, "no DEV/tdx_guest DEV/sev-guest"},
		{"snp", []string{"tdx_guest", "sev-guest"}, 2, "it must be tdx, sev-snp or any"},
		{"", []string{"tdx_guest", "sev-guest"}, 2, "it must be tdx, sev-snp or any"},
	} {
		t.Run("tee="+tc.tee+" with "+strings.Join(tc.present, "+"), func(t *testing.T) {
			dev := t.TempDir()
			for _, name := range tc.present {
				// A character device, as the check asks, that needs no root.
				if err := os.Symlink("/dev/null", filepath.Join(dev, name)); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "bash", script, tc.tee)
			cmd.Env = append(os.Environ(), "TEE_GUEST_DEV="+dev)
			out, err := cmd.CombinedOutput()
			got := 0
			if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
				got = exit.ExitCode()
			} else if err != nil {
				t.Fatalf("running the check: %v", err)
			}
			want := strings.ReplaceAll(tc.output, "DEV", dev)
			if got != tc.exit || !strings.Contains(string(out), want) {
				t.Errorf("exit = %d, want %d with %q; output: %s", got, tc.exit, want, out)
			}
		})
	}
}
