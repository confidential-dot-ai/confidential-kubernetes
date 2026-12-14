package sessionagent

import (
	"os/exec"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/apart"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/timerslack"
)

// startForSession starts cmd, the container runtime or a command, with the
// kernel's default timer slack, whatever the agent gave its own threads.
func startForSession(cmd *exec.Cmd) error { return timerslack.StartWithDefault(cmd.Start) }

// startWide starts cmd for a session with every processor of the guest: an
// agent kept to fewer has no thread with them.
func startWide(cmd *exec.Cmd) error {
	return apart.StartWide(func() error { return startForSession(cmd) })
}
