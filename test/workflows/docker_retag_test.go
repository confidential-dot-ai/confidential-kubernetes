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

// retagStep returns the step that copies the images of the commit before.
func retagStep(t *testing.T) workflowStep {
	t.Helper()
	for _, step := range readWorkflow(t, "docker.yml").Jobs["retag-unchanged"].Steps {
		if strings.HasPrefix(step.Name, "Retag ") {
			return step
		}
	}
	t.Fatal("missing retag step")
	return workflowStep{}
}

// retagWorld is a registry and the Docker runs at the commit before, as the
// retag step's oras and gh see them. Each sleep of the step is one event.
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
manifest) [ ! -e "$RETAG_WORLD/manifest-down" ] && [ -f "$(ref "$3")" ] ;;
resolve)
  [ ! -e "$RETAG_WORLD/resolve-down" ] || exit 1
  cat "$(ref "$2")"
  ;;
repo)
  [ ! -e "$RETAG_WORLD/tags-down" ] || exit 1
  find "$RETAG_WORLD/tags" -type f -name "${3//\//_}:*" | sed 's/.*://'
  ;;
tag) cp "$(ref "$2")" "$(ref "${2%:*}:$3")" ;;
*) exit 2 ;;
esac
`,
		// gh applies the step's own --jq to the runs.
		"gh": `case "$*" in
*"/actions/workflows/docker.yml/runs?head_sha=$BEFORE_SHA"*) ;;
*) echo "unexpected query: $*" >&2; exit 2 ;;
esac
[ ! -e "$RETAG_WORLD/api-down" ] || exit 1
while [ "$#" -gt 0 ] && [ "$1" != --jq ]; do shift; done
jq -r "$2" "$RETAG_WORLD/runs"
`,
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
		runs[i] = fmt.Sprintf(`{"status":%q}`, status)
	}
	return `{"workflow_runs":[` + strings.Join(runs, ",") + `]}`
}

// runs sets the status of each Docker run at the commit before.
func (w *retagWorld) runs(statuses ...string) { w.write("runs", retagRuns(statuses...), 0o644) }

// then queues what happens during the step's next sleep, as shell.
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
	step := retagStep(w.t)
	matrix := `{"include":[{"image":"` + strings.Join(images, `"},{"image":"`) + `"}]}`
	cmd := exec.CommandContext(w.t.Context(), "bash", "-c", step.Run)
	cmd.Env = append(os.Environ(), "PATH="+filepath.Join(w.dir, "bin")+":"+os.Getenv("PATH"), "RETAG_WORLD="+w.dir,
		"MATRIX="+matrix, "FULL_SHA="+retagHead, "BEFORE_SHA="+retagBefore, "GITHUB_REPOSITORY=owner/repo", "GH_TOKEN=token",
		"TAG_WAIT_SECONDS="+step.Env["TAG_WAIT_SECONDS"], "SETTLE_WAIT_SECONDS="+step.Env["SETTLE_WAIT_SECONDS"])
	cmd.Env = append(cmd.Env, w.env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (w *retagWorld) slept() int {
	raw, _ := os.ReadFile(filepath.Join(w.dir, "slept"))
	return strings.Count(string(raw), "\n")
}

// pending counts the queued events the step did not sleep through.
func (w *retagWorld) pending() int {
	left, _ := os.ReadDir(filepath.Join(w.dir, "events"))
	return len(left)
}

// copied fails unless the step gave image the digest want after waits sleeps.
func (w *retagWorld) copied(image, want string, waits int) {
	w.t.Helper()
	out, err := w.run(image)
	if got := w.digest(image, retagHead[:7]); err != nil || got != want || w.slept() != waits {
		w.t.Fatalf("copied %q after %d waits, want %q after %d: %v\n%s", got, w.slept(), want, waits, err, out)
	}
}

// An unchanged image is copied from the commit before only once no Docker run
// at that commit can still move its tag.
func TestRetagWaitsForTheRunsOfTheCommitBefore(t *testing.T) {
	before, head := retagBefore[:7], retagHead[:7]

	for _, status := range []string{"queued", "waiting", "in_progress"} {
		t.Run("a run that is "+status, func(t *testing.T) {
			w := newRetagWorld(t)
			w.tag(retagA, before, "built")
			w.runs("completed", status)
			w.then(1, w.setRuns("completed", "completed"))
			w.copied(retagA, "built", 1)
		})
	}
	t.Run("a run that completed", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "built")
		w.runs("completed")
		w.copied(retagA, "built", 0)
	})
	t.Run("a commit with no run listed", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "built")
		w.runs()
		w.copied(retagA, "built", 0)
	})
	t.Run("a tag that appears before its run completes", func(t *testing.T) {
		w := newRetagWorld(t)
		w.runs("in_progress")
		w.then(1, w.setTag(retagA, before, "built"))
		w.then(2, w.setRuns("completed"))
		w.copied(retagA, "built", 2)
	})
	t.Run("runs that cannot be listed", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "built")
		w.runs("completed")
		w.write("api-down", "", 0o644)
		w.then(1, fmt.Sprintf("rm %q", filepath.Join(w.dir, "api-down")))
		w.copied(retagA, "built", 1)
	})
	t.Run("an image this commit is tagged with already", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "provisional")
		w.tag(retagA, head, "rebuilt")
		w.runs("in_progress")
		w.copied(retagA, "rebuilt", 0)
	})
}

// A release run pushes its images, stages a rebuild of each, and then points
// the commit's tags at the rebuilds: only those are copied.
func TestRetagCopiesWhatAReleaseAtTheCommitBeforePromoted(t *testing.T) {
	before, head, staged := retagBefore[:7], retagHead[:7], "release-"+retagBefore

	t.Run("a release still promoting its images", func(t *testing.T) {
		w := newRetagWorld(t)
		for _, image := range []string{retagA, retagB} {
			w.tag(image, before, "provisional")
			w.tag(image, staged, "released")
		}
		w.runs("in_progress")
		w.then(1, w.setTag(retagA, before, "released"))
		w.then(2, w.setTag(retagB, before, "released"), w.setRuns("completed"))
		if out, err := w.run(retagA, retagB); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if got := w.digest(retagA, head) + " " + w.digest(retagB, head); got != "released released" || w.slept() != 2 {
			t.Fatalf("copied %q after %d waits, want both images as the release left them", got, w.slept())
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
		if out, err := w.run(retagA, retagB); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if got := w.digest(retagA, head) + " " + w.digest(retagB, head); got != "built released" || w.slept() != 1 {
			t.Fatalf("copied %q after %d waits, want the promoted image", got, w.slept())
		}
		if _, err := os.Stat(early); err == nil {
			t.Fatal("an image was copied while another was not promoted")
		}
	})
	t.Run("a release that promoted", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "released")
		w.tag(retagA, staged, "released")
		w.runs("completed")
		w.copied(retagA, "released", 0)
	})
	t.Run("tags that cannot be listed", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "built")
		w.runs("completed")
		w.write("tags-down", "", 0o644)
		w.then(1, fmt.Sprintf("rm %q", filepath.Join(w.dir, "tags-down")))
		w.copied(retagA, "built", 1)
	})
}

// A wait that runs out names what it waited for and what repairs it. The tag
// has its own, shorter, wait.
func TestRetagSaysWhatItWaitedFor(t *testing.T) {
	before, head := retagBefore[:7], retagHead[:7]
	staged := func(w *retagWorld) {
		w.tag(retagA, before, "provisional")
		w.tag(retagA, "release-"+retagBefore, "released")
		w.runs("completed")
	}
	tests := []struct {
		name, limit, want string
		world             func(*retagWorld)
	}{
		{"a tag that never appears", "TAG_WAIT_SECONDS=0", "dispatch this workflow at " + retagBefore, func(w *retagWorld) {
			w.runs("completed")
			w.then(1, "true")
		}},
		{"runs that do not end", "SETTLE_WAIT_SECONDS=0", "re-run this job once they have", func(w *retagWorld) {
			w.tag(retagA, before, "built")
			w.runs("in_progress")
		}},
		{"a tag its run has not made", "SETTLE_WAIT_SECONDS=0", "did not appear, and the Docker runs at " + retagBefore + " had not ended", func(w *retagWorld) {
			w.runs("in_progress")
		}},
		{"a release that does not promote", "SETTLE_WAIT_SECONDS=0", "re-run the Docker run of the push at " + retagBefore, staged},
		{"a release that cannot promote", "SETTLE_WAIT_SECONDS=0", "dispatch this workflow at " + retagHead + " to publish every image, then re-run this job", staged},
		{"tags that cannot be listed", "SETTLE_WAIT_SECONDS=0", "the tags of " + retagA + " could not be read", func(w *retagWorld) {
			w.tag(retagA, before, "built")
			w.runs("completed")
			w.write("tags-down", "", 0o644)
		}},
		{"a staged image that cannot be resolved", "SETTLE_WAIT_SECONDS=0", "the tags of " + retagA + " could not be read", func(w *retagWorld) {
			staged(w)
			w.write("resolve-down", "", 0o644)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newRetagWorld(t)
			tt.world(w)
			w.env = []string{tt.limit}
			out, err := w.run(retagA)
			if err == nil || !strings.Contains(out, "::error::") || !strings.Contains(out, tt.want) || w.digest(retagA, head) != "" || w.pending() != 0 {
				t.Fatalf("after %d waits: %v, copied %q, want an error with %q\n%s", w.slept(), err, w.digest(retagA, head), tt.want, out)
			}
		})
	}
	t.Run("runs outlast the wait for the tag", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "built")
		w.runs("in_progress")
		w.then(1, w.setRuns("completed"))
		w.env = []string{"TAG_WAIT_SECONDS=0"}
		w.copied(retagA, "built", 1)
	})
	t.Run("one failed read of the tag is not its absence", func(t *testing.T) {
		w := newRetagWorld(t)
		w.tag(retagA, before, "built")
		w.runs("completed")
		w.write("manifest-down", "", 0o644)
		w.then(1, fmt.Sprintf("rm %q", filepath.Join(w.dir, "manifest-down")))
		w.env = []string{"TAG_WAIT_SECONDS=0"}
		w.copied(retagA, "built", 1)
	})
	t.Run("a failed read is forgotten once the tag is read", func(t *testing.T) {
		w := newRetagWorld(t)
		staged(w)
		down := filepath.Join(w.dir, "manifest-down")
		w.write("manifest-down", "", 0o644)
		w.then(1, fmt.Sprintf("rm %q", down))
		w.then(2, fmt.Sprintf(": > %q", down))
		w.then(3, fmt.Sprintf("rm %q", down), w.setTag(retagA, before, "released"))
		w.env = []string{"TAG_WAIT_SECONDS=0"}
		w.copied(retagA, "released", 3)
	})
	t.Run("a run in flight may yet make the tag", func(t *testing.T) {
		w := newRetagWorld(t)
		w.runs("in_progress")
		w.then(1, w.setTag(retagA, before, "built"))
		w.then(2, w.setRuns("completed"))
		w.env = []string{"TAG_WAIT_SECONDS=0"}
		w.copied(retagA, "built", 2)
	})
}

// The retag job lists the Docker runs at the commit before, and outlasts its wait.
func TestRetagJobMayListRunsAndOutlastsItsWait(t *testing.T) {
	var doc struct {
		Jobs map[string]struct {
			Permissions    map[string]string
			TimeoutMinutes int `yaml:"timeout-minutes"`
		}
	}
	readYAML(t, "../../.github/workflows/docker.yml", &doc)
	job := doc.Jobs["retag-unchanged"]
	if got := job.Permissions; got["actions"] != "read" || got["packages"] != "write" || got["contents"] != "read" {
		t.Fatalf("retag-unchanged permissions = %v, want actions: read, contents: read, packages: write", got)
	}
	var settle, tag int
	env := retagStep(t).Env
	if _, err := fmt.Sscan(env["SETTLE_WAIT_SECONDS"]+" "+env["TAG_WAIT_SECONDS"], &settle, &tag); err != nil {
		t.Fatal(err)
	}
	if tag <= 0 || settle < tag || job.TimeoutMinutes*60 <= settle {
		t.Fatalf("waits of %ds for the tag and %ds for the runs in a job of %dm", tag, settle, job.TimeoutMinutes)
	}

	// The release job waits for older runs as long as a retag may hold one.
	var release struct {
		Env  map[string]string
		Jobs map[string]struct {
			TimeoutMinutes int `yaml:"timeout-minutes"`
		}
	}
	readYAML(t, "../../.github/workflows/semver-tag.yml", &release)
	var attempts, interval int
	if _, err := fmt.Sscanf(release.Env["RELEASE_WAIT_ATTEMPTS"]+" "+release.Env["RELEASE_WAIT_INTERVAL"], "%d %ds", &attempts, &interval); err != nil {
		t.Fatal(err)
	}
	if wait := attempts * interval; wait < settle || release.Jobs["calculate"].TimeoutMinutes*60 <= wait {
		t.Fatalf("the release job waits %ds for older runs in a job of %dm, and a retag may hold one for %ds", wait, release.Jobs["calculate"].TimeoutMinutes, settle)
	}
}
