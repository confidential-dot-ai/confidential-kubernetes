package workflows

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMergeGroupOwn runs merge-group-own.sh against a stand-in for gh that
// answers with a queue: only a group of this repository's own pull
// requests, none a bot's, is one Integration may send to a Cloud runner.
func TestMergeGroupOwn(t *testing.T) {
	script, err := filepath.Abs("../../.github/scripts/merge-group-own.sh")
	if err != nil {
		t.Fatal(err)
	}
	const sha = "0123456789abcdef0123456789abcdef01234567"
	const ref = "refs/heads/gh-readonly-queue/main/pr-7-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	entry := func(position, number, oid, cross, author string) string {
		return `{"position":` + position + `,"headCommit":{"oid":"` + oid + `"},"pullRequest":{"number":` + number +
			`,"isCrossRepository":` + cross + `,"author":` + author + `}}`
	}
	user, bot := `{"__typename":"User"}`, `{"__typename":"Bot"}`
	mine := entry("2", "7", sha, "false", user)
	for _, tc := range []struct {
		name, ref, queue, want string
		ghFails                bool
	}{
		{name: "alone", ref: ref, queue: mine, want: "true"},
		{name: "behind an own pull request", ref: ref, queue: entry("1", "5", "b", "false", user) + "," + mine, want: "true"},
		{name: "behind a fork's", ref: ref, queue: entry("1", "5", "b", "true", user) + "," + mine, want: "false"},
		{name: "behind a bot's", ref: ref, queue: entry("1", "5", "b", "false", bot) + "," + mine, want: "false"},
		{name: "behind one with no author", ref: ref, queue: entry("1", "5", "b", "false", "null") + "," + mine, want: "false"},
		{name: "a fork's own entry", ref: ref, queue: entry("2", "7", sha, "true", user), want: "false"},
		// A later entry is not in this group.
		{name: "ahead of a fork's", ref: ref, queue: mine + "," + entry("3", "9", "c", "true", user), want: "true"},
		{name: "the entry moved to another commit", ref: ref, queue: entry("2", "7", "other", "false", user), want: "false"},
		{name: "no entry", ref: ref, queue: "", want: "false"},
		{name: "not a queue ref", ref: "refs/heads/main", queue: mine, want: "false"},
		{name: "the queue cannot be read", ref: ref, queue: mine, ghFails: true, want: "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			gh := "#!/bin/sh\ncat <<'JSON'\n[" + tc.queue + "]\nJSON\n"
			if tc.ghFails {
				gh = "#!/bin/sh\nexit 1\n"
			}
			if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(gh), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", script)
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GITHUB_REF="+tc.ref, "GITHUB_SHA="+sha, "GITHUB_REPOSITORY=owner/name", "BASE_REF=refs/heads/main")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("the script must answer, not fail: %v", err)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Errorf("answer = %q, want %q", got, tc.want)
			}
		})
	}
}
