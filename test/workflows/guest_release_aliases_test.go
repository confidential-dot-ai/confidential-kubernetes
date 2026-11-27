package workflows

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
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
