package workflows

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var (
	pushesGuestRepository = regexp.MustCompile(`IMAGE[=:] ?\S*confidential-dot-ai/guests/([a-z0-9-]+)`)
	// The images= table of release-guests.sh: [guest]=image.
	aliasesGuestRepository = regexp.MustCompile(`\[[a-z]+\]=([a-z0-9-]+)`)
)

// A release alias names a digest the build pushed, so it lands only on a repository the build pushed to.
func TestReleaseAliasesTheGuestRepositoriesTheBuildPushes(t *testing.T) {
	pushed := guestRepositories(t, "workflows/c8s-image.yml", pushesGuestRepository)
	aliased := guestRepositories(t, "scripts/release-guests.sh", aliasesGuestRepository)
	if !slices.Equal(pushed, aliased) {
		t.Errorf("c8s-image.yml pushes guests/%v, but release-guests.sh aliases guests/%v", pushed, aliased)
	}
}

// Every source compiled or embedded into build/c8s (c8s-operator) must mark
// both worker and Trust Authority guest images as changed so neither is
// retagged onto a stale commit.
func TestGuestImageChangesCoversShippedSources(t *testing.T) {
	pins := "../../.github/build-pins.json"
	script := "../../.github/scripts/guest-image-changes.sh"
	// Deduplicate by directory + file extension so every package and embed path
	// is exercised without spawning hundreds of identical classifier calls.
	seen := map[string]bool{}
	var samples []string
	for _, path := range shippedSources(t) {
		key := filepath.Dir(path) + "|" + filepath.Ext(path)
		if !seen[key] {
			seen[key] = true
			samples = append(samples, path)
		}
	}
	dir := t.TempDir()
	changedFile := filepath.Join(dir, "changed")
	for _, path := range samples {
		if err := os.WriteFile(changedFile, []byte(path+"\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.CommandContext(t.Context(), "bash", script, "classify", pins, pins, changedFile).CombinedOutput()
		if err != nil {
			t.Fatalf("classify %s: %v\n%s", path, err, out)
		}
		if got := strings.TrimSpace(string(out)); got != "worker=true\nta=true" {
			t.Errorf("shipped source %s classified as %q, want worker=true\\nta=true", path, got)
		}
	}
}

func guestRepositories(t *testing.T, file string, namesRepository *regexp.Regexp) []string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("../../.github", file))
	if err != nil {
		t.Fatal(err)
	}
	var repositories []string
	for _, match := range namesRepository.FindAllSubmatch(body, -1) {
		repositories = append(repositories, string(match[1]))
	}
	if len(repositories) == 0 {
		t.Fatalf("%s names no guest image repository", file)
	}
	slices.Sort(repositories)
	return repositories
}

func TestPublishRetagNeverBypassesReleases(t *testing.T) {
	var doc struct {
		Jobs map[string]struct {
			Needs       yaml.Node
			If          string
			Environment string
			Permissions map[string]string
			Steps       []workflowStep
		}
	}
	readYAML(t, "../../.github/workflows/c8s-image-publish.yml", &doc)

	foundClassify := false
	for _, step := range doc.Jobs["release-context"].Steps {
		if step.ID == "classify" {
			foundClassify = true
			if !strings.Contains(step.Run, "git diff --no-renames --name-only -z") {
				t.Error("c8s-image-publish.yml classify must pass --no-renames so cross-profile moves mark both images changed")
			}
			if !strings.Contains(step.Run, "if ! result=$(bash .github/scripts/guest-image-changes.sh classify") {
				t.Error("c8s-image-publish.yml classify must fail closed to a full build when guest-image-changes.sh classify exits non-zero")
			}
		}
	}
	if !foundClassify {
		t.Fatal("c8s-image-publish.yml release-context missing classify step")
	}

	retag := doc.Jobs["retag-unchanged"]
	if !slices.Contains(names(t, retag.Needs), "release-context") {
		t.Error("retag-unchanged must depend on release-context")
	}
	if !strings.Contains(retag.If, "needs.release-context.outputs.tag == ''") {
		t.Errorf("retag-unchanged must skip on releases, got if=%q", retag.If)
	}
	if retag.Permissions["packages"] != "write" {
		t.Errorf("retag-unchanged needs packages: write, got %q", retag.Permissions["packages"])
	}

	promote := doc.Jobs["promote-release"]
	if promote.Environment != "release" || !slices.Equal(names(t, promote.Needs), []string{"build-and-push", "release-context"}) {
		t.Errorf("promote-release must keep protected release environment and dependencies, got env=%q needs=%v", promote.Environment, names(t, promote.Needs))
	}
	if !strings.Contains(promote.If, "needs.release-context.outputs.tag != ''") {
		t.Errorf("promote-release must require non-empty release tag, got if=%q", promote.If)
	}

	sign := doc.Jobs["sign-guests"]
	if sign.Environment != "release" || !slices.Equal(names(t, sign.Needs), []string{"promote-release", "release-context"}) {
		t.Errorf("sign-guests must keep protected release environment and dependencies, got env=%q needs=%v", sign.Environment, names(t, sign.Needs))
	}
}
