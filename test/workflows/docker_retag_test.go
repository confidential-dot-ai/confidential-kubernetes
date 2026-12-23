package workflows

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	retagBefore = "1111111111111111111111111111111111111111"
	retagHead   = "2222222222222222222222222222222222222222"
	retagA      = "ghcr.io/owner/a"
	retagB      = "ghcr.io/owner/b"
)

func publicationStep(t *testing.T, workflow, job, name string) workflowStep {
	t.Helper()
	for _, step := range readWorkflow(t, workflow).Jobs[job].Steps {
		if strings.HasPrefix(step.Name, name) {
			return step
		}
	}
	t.Fatal("missing step", name)
	return workflowStep{}
}

// Each sleep advances the fake registry and Docker runs by one event.
type retagWorld struct {
	t   *testing.T
	dir string
	env []string
}

func newRetagWorld(t *testing.T) *retagWorld {
	t.Helper()
	w := &retagWorld{t: t, dir: t.TempDir()}
	for _, dir := range []string{"bin", "tags", "events"} {
		if err := os.Mkdir(filepath.Join(w.dir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, script := range map[string]string{
		"oras": `ref() { printf '%s/tags/%s' "$RETAG_WORLD" "${1//\//_}"; }
case "$1" in
resolve)
  if [[ -e "$RETAG_WORLD/short-down" || ( "$2" == *:release-* && -e "$RETAG_WORLD/resolve-down" ) ]]; then exit 1; fi
  cat "$(ref "$2")"
  if [ "${FAIL_RECHECK:-}" = "${2%:*}" ]; then touch "$RETAG_WORLD/recheck-down"; fi
  if [ -e "$RETAG_WORLD/move" ]; then printf moved >"$(ref "$2")"; fi
  ;;
repo)
  [ ! -e "$RETAG_WORLD/tags-down" ] || { cat "$RETAG_WORLD/tags-down" >&2; exit 1; }
  if [ "${FAIL_RECHECK:-}" = "$3" ] && [ -e "$RETAG_WORLD/recheck-down" ]; then exit 1; fi
  find "$RETAG_WORLD/tags" -type f -name "${3//\//_}:*" | sed 's/.*://'
  ;;
tag) printf '%s' "${2#*@}" >"$(ref "${2%@*}:$3")" ;;
*) exit 2 ;;
esac
`,
		"gh": `case "$*" in
*"/actions/workflows/docker.yml/runs?head_sha=$BEFORE_SHA"*) ;;
*) echo "unexpected query: $*" >&2; exit 2 ;;
esac
[ ! -e "$RETAG_WORLD/api-down" ] || exit 1
while [ "$#" -gt 0 ] && [ "$1" != --jq ]; do shift; done
jq -r "$2" "$RETAG_WORLD/runs"
`,
		"timeout": `shift 2; exec "$@"`,
		"sleep": `next="$(find "$RETAG_WORLD/events" -type f | sort | head -n 1)"
[ -n "$next" ] || { echo "the step waits and nothing more will happen" >&2; exit 1; }
. "$next"
rm "$next"
echo >> "$RETAG_WORLD/slept"
`,
	} {
		w.write(filepath.Join("bin", name), "#!/usr/bin/env bash\nset -euo pipefail\n"+script, 0o755)
	}
	return w
}

func (w *retagWorld) write(name, content string, mode os.FileMode) {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.dir, name), []byte(content), mode); err != nil {
		w.t.Fatal(err)
	}
}

func (w *retagWorld) ref(image, tag string) string {
	return filepath.Join(w.dir, "tags", strings.ReplaceAll(image, "/", "_")+":"+tag)
}

func (w *retagWorld) tag(image, tag, digest string) {
	w.write(filepath.Join("tags", filepath.Base(w.ref(image, tag))), digest, 0o644)
}

func (w *retagWorld) digest(image, tag string) string {
	raw, _ := os.ReadFile(w.ref(image, tag))
	return string(raw)
}

func retagRuns(statuses ...string) string {
	runs := make([]string, len(statuses))
	for i, status := range statuses {
		event, conclusion := "push", "success"
		if status == "dispatch" {
			event, status = "workflow_dispatch", "completed"
		}
		if status == "failure" || status == "cancelled" {
			status, conclusion = "completed", status
		}
		runs[i] = fmt.Sprintf(`{"event":%q,"status":%q,"conclusion":%q}`, event, status, conclusion)
	}
	return `{"workflow_runs":[` + strings.Join(runs, ",") + `]}`
}

func (w *retagWorld) runs(statuses ...string) { w.write("runs", retagRuns(statuses...), 0o644) }

func (w *retagWorld) then(n int, shell ...string) {
	w.write(filepath.Join("events", fmt.Sprintf("%02d", n)), strings.Join(shell, "\n")+"\n", 0o644)
}

func (w *retagWorld) setTag(image, tag, digest string) string {
	return fmt.Sprintf("printf %s > %q", digest, w.ref(image, tag))
}

func (w *retagWorld) setRuns(statuses ...string) string {
	return fmt.Sprintf("printf '%%s' '%s' > %q", retagRuns(statuses...), filepath.Join(w.dir, "runs"))
}

func (w *retagWorld) run(images ...string) (string, error) {
	w.t.Helper()
	step := publicationStep(w.t, "docker.yml", "retag-unchanged", "Retag ")
	matrix := `{"include":[{"image":"` + strings.Join(images, `"},{"image":"`) + `"}]}`
	cmd := exec.CommandContext(w.t.Context(), "bash", "-c", step.Run)
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(w.dir, "bin")+":"+os.Getenv("PATH"), "RETAG_WORLD="+w.dir,
		"MATRIX="+matrix, "FULL_SHA="+retagHead, "BEFORE_SHA="+retagBefore, "GITHUB_REPOSITORY=owner/repo", "GH_TOKEN=token",
		"SETTLE_WAIT_SECONDS="+step.Env["SETTLE_WAIT_SECONDS"])
	cmd.Env = append(cmd.Env, w.env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (w *retagWorld) slept() int {
	raw, _ := os.ReadFile(filepath.Join(w.dir, "slept"))
	return strings.Count(string(raw), "\n")
}

func (w *retagWorld) copied(image, want string, waits int) {
	w.t.Helper()
	out, err := w.run(image)
	if got := w.digest(image, retagHead[:7]); err != nil || got != want || w.slept() != waits {
		w.t.Fatalf("copied %q after %d waits, want %q after %d: %v\n%s", got, w.slept(), want, waits, err, out)
	}
}

func TestRetagWaitsForTheRunsOfTheCommitBefore(t *testing.T) {
	before := retagBefore[:7]

	for _, status := range []string{"queued", "waiting", "in_progress"} {
		t.Run("a run that is "+status, func(t *testing.T) {
			w := newRetagWorld(t)
			w.tag(retagA, before, "built")
			w.runs("completed", status)
			w.then(1, w.setRuns("completed", "completed"))
			w.copied(retagA, "built", 1)
		})
	}
	for _, result := range []string{"failure", "cancelled", "dispatch"} {
		w := newRetagWorld(t)
		w.tag(retagA, before, "partial")
		w.runs("in_progress")
		w.then(1, w.setRuns(result))
		if out, err := w.run(retagA); err == nil || !strings.Contains(out, "failed or was dispatched") || w.slept() != 1 || w.digest(retagA, retagHead[:7]) != "" {
			t.Fatalf("late %s: %v, %s", result, err, out)
		}
	}
	t.Run("runs that cannot be listed", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "built")
		w.runs("completed")
		w.write("api-down", "", 0o644)
		w.then(1, fmt.Sprintf("rm %q", filepath.Join(w.dir, "api-down")))
		w.copied(retagA, "built", 1)
	})
}

func TestRetagCopiesWhatAReleaseAtTheCommitBeforePromoted(t *testing.T) {
	before, head, staged := retagBefore[:7], retagHead[:7], "release-"+retagBefore

	t.Run("a release still promoting its images", func(t *testing.T) {
		w := newRetagWorld(t)
		for _, image := range []string{retagA, retagB} {
			w.tag(image, before, "provisional")
			w.tag(image, staged, "released")
		}
		w.runs("in_progress")
		w.then(1, w.setTag(retagA, before, "released"), `touch "$RETAG_WORLD/resolve-down"`)
		w.then(2, w.setTag(retagB, before, "released"), w.setRuns("completed"))
		w.then(3, `rm "$RETAG_WORLD/resolve-down"`)
		if out, err := w.run(retagA, retagB); err != nil || w.digest(retagA, head) != "released" || w.digest(retagB, head) != "released" || w.slept() != 3 {
			t.Fatalf("promotion: %v, %s", err, out)
		}
	})
	t.Run("a release that failed before it promoted an image", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "built")
		w.tag(retagB, before, "provisional")
		w.tag(retagB, staged, "released")
		w.runs("completed")
		early := filepath.Join(w.dir, "early")
		w.then(1, fmt.Sprintf("[ ! -e %q ] || touch %q", w.ref(retagA, head), early), w.setTag(retagB, before, "released"))
		if out, err := w.run(retagA, retagB); err != nil || w.digest(retagA, head) != "built" || w.digest(retagB, head) != "released" || w.slept() != 1 {
			t.Fatalf("delayed promotion: %v, %s", err, out)
		}
		if _, err := os.Stat(early); err == nil {
			t.Fatal("an image was copied while another was not promoted")
		}
	})
}

func TestRetagReportsFailedRecheckAndContinues(t *testing.T) {
	w := newRetagWorld(t)
	w.runs("completed")
	w.env = append(w.env, "FAIL_RECHECK="+retagA)
	w.tag(retagA, retagBefore[:7], "first")
	w.tag(retagB, retagBefore[:7], "second")
	out, err := w.run(retagA, retagB)
	if err == nil || !strings.Contains(out, "::error::not retagged: "+retagA) || w.digest(retagA, retagHead[:7]) != "" || w.digest(retagB, retagHead[:7]) != "second" {
		t.Fatalf("recheck failure: %v, output %q", err, out)
	}
}

func TestRetagSaysWhatItWaitedFor(t *testing.T) {
	before, head := retagBefore[:7], retagHead[:7]
	for _, tt := range []struct{ name, status, fault, want string }{
		{"absent tag", "completed", "", "dispatch this workflow at " + retagBefore},
		{"busy", "in_progress", "", "the Docker runs at " + retagBefore + " had not ended"},
		{"not promoted", "completed", "staged", "re-run the Docker run of the push at " + retagBefore},
		{"absent repository", "completed", "absent", "dispatch this workflow at " + retagBefore},
		{"listing", "completed", "tags-down", "the tags of " + retagA + " could not be read"},
		{"source", "completed", "short-down", "the digest of " + retagA + ":" + before + " could not be read"},
		{"staged", "completed", "resolve-down", "the digest of " + retagA + ":release-" + retagBefore + " could not be read"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newRetagWorld(t)
			w.runs(tt.status)
			if tt.fault == "absent" {
				w.write("tags-down", "NAME_UNKNOWN", 0o644)
			} else if tt.fault != "" {
				w.tag(retagA, before, "provisional")
				w.tag(retagA, "release-"+retagBefore, "released")
				w.write(tt.fault, "", 0o644)
			}
			w.env = []string{"SETTLE_WAIT_SECONDS=0"}
			out, err := w.run(retagA)
			if err == nil || !strings.Contains(out, "::error::") || !strings.Contains(out, tt.want) || w.digest(retagA, head) != "" {
				t.Fatalf("after %d waits: %v, copied %q, want an error with %q\n%s", w.slept(), err, w.digest(retagA, head), tt.want, out)
			}
		})
	}
	t.Run("a tag moved after validation", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "checked")
		w.write("move", "", 0o644)
		w.runs("completed")
		w.copied(retagA, "checked", 0)
	})
	t.Run("a failed listing cannot replace a dispatched image", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "old")
		w.tag(retagA, head, "dispatched")
		w.runs("in_progress")
		w.write("tags-down", "", 0o644)
		w.then(1, fmt.Sprintf("rm %q", filepath.Join(w.dir, "tags-down")))
		w.copied(retagA, "dispatched", 1)
	})
	t.Run("missing tags on different images", func(t *testing.T) {
		w := newRetagWorld(t)
		w.runs("completed")
		w.then(1, w.setTag(retagA, before, "a"))
		w.then(2, w.setTag(retagB, before, "b"))
		if out, err := w.run(retagA, retagB); err != nil || w.slept() != 2 || w.digest(retagA, head) != "a" || w.digest(retagB, head) != "b" {
			t.Fatalf("retag: %v, %s", err, out)
		}
	})
}

func TestRetagJobMayListRunsAndOutlastsItsWait(t *testing.T) {
	job := readWorkflow(t, "docker.yml").Jobs["retag-unchanged"]
	if got := job.Permissions; got["actions"] != "read" || got["packages"] != "write" || got["contents"] != "read" {
		t.Fatalf("retag-unchanged permissions = %v, want actions: read, contents: read, packages: write", got)
	}
	release := readWorkflow(t, "semver-tag.yml")
	for value, minutes := range map[string]int{
		publicationStep(t, "docker.yml", "retag-unchanged", "Retag ").Env["SETTLE_WAIT_SECONDS"]: job.TimeoutMinutes,
		release.Env["RELEASE_WAIT_SECONDS"]: release.Jobs["calculate"].TimeoutMinutes,
	} {
		var seconds int
		if _, err := fmt.Sscan(value, &seconds); err != nil || seconds <= 0 || seconds >= minutes*60 {
			t.Fatalf("invalid wait %q in a %dm job", value, minutes)
		}
	}
}

func TestBusyPublisherRebuildsInsteadOfRetagging(t *testing.T) {
	step := publicationStep(t, "docker.yml", "changes", "Build Docker matrix")
	for status, reuse := range map[string]bool{"in_progress": false, "completed": true, "dispatch": false, "queued": false, "missing": false, "error": false, "failure": false, "cancelled": false} {
		w := newRetagWorld(t)
		switch status {
		case "error":
			w.write("api-down", "", 0o644)
		case "missing":
			w.runs()
		default:
			w.runs("completed", status)
		}
		cmd := exec.CommandContext(t.Context(), "bash", "-c", step.Run+"\ncat \"$GITHUB_OUTPUT\"")
		cmd.Dir = "../.."
		cmd.Env = append(os.Environ(), "PATH="+w.dir+"/bin:"+os.Getenv("PATH"), "RETAG_WORLD="+w.dir, "BEFORE_SHA="+retagBefore,
			"GITHUB_EVENT_NAME=push", "GITHUB_REPOSITORY=owner/repo", "GITHUB_OUTPUT="+w.dir+"/out", "SHARED=false",
			"C8S=false", "TA=false", "TA_KATA=false", "GET_CERT=false", "ARMTLS_MESH=false", "NRI_IMAGE_POLICY=false", "VOLUMED=false")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), fmt.Sprintf("has_retag=%t", reuse)) || !strings.Contains(string(out), fmt.Sprintf("has_images=%t", !reuse)) {
			t.Fatalf("%s: %v, %s", status, err, out)
		}
	}
}

func TestGuestReuseChecksBakedComponents(t *testing.T) {
	step := publicationStep(t, "c8s-image-publish.yml", "release-context", "Classify guest-image changes")
	for component, want := range map[string]string{"none": "false false", "c8s-operator": "true true", "armtls-mesh": "true false", "volumed": "true false", "nri-image-policy": "true false"} {
		for _, mode := range []string{"error", "changed", "absent"} {
			cmd := exec.CommandContext(t.Context(), "bash", "-eu", "-c", `
GITHUB_OUTPUT="$RUNNER_TEMP/out" GITHUB_STEP_SUMMARY=/dev/null RELEASE_TAG= HEAD_SHA=2222222 GITHUB_REPOSITORY=owner/repo
git() { :; }
bash() { echo before=1111111; echo worker=false; echo ta=false; }
timeout() {
  local digit=1
  if [[ "$4" == */"$TARGET":2222222 ]]; then
    if [[ "$MODE" == absent ]]; then return 0; fi
    [[ "$MODE" == changed ]] || return 1
    digit=2
  fi
  printf 'sha256:%064d\n' "$digit"
}
`+step.Run+`
sed -n 's/^.*_changed=//p' "$GITHUB_OUTPUT"`)
			cmd.Dir = "../.."
			cmd.Env = append(os.Environ(), "RUNNER_TEMP="+t.TempDir(), "TARGET="+component, "MODE="+mode)
			if out, err := cmd.CombinedOutput(); err != nil || strings.Join(strings.Fields(string(out)), " ") != want {
				t.Fatalf("%s %s: %v, %s", component, mode, err, out)
			}
		}
	}
}
