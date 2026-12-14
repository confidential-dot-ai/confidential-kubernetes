package sessionagent_test

import (
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sessionagent"
)

// An agent that keeps an account of its bind writes it once, after the line
// that says what the bind's call cost: the account is closed before either
// is written, and what the guest answered before its bind left none.
func TestAgentWritesItsAccountOfItsBindOnceTheCallHasEnded(t *testing.T) {
	const account, call = "the agent's own account of its bind", "a bind's call ended"
	p := newPool(t)
	log := &said{}
	p.cfg.Logger, p.cfg.BindProfile = slog.New(log), sessionagent.NewBindProfile()
	p.start(t)
	c := found(t, p)
	_ = c.state(t)
	if log.has(account) {
		t.Fatal("a guest nobody has bound wrote an account of its bind")
	}
	message := c.seal(t, c.access, c.bind, false)
	if result := ran(t, message, c.post(t, c.bind, message.Sealed)); result.ExitCode != 0 {
		t.Fatalf("the command that came with the bind: %+v", result)
	}
	for deadline := time.Now().Add(10 * time.Second); !log.has(account); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the bind's call ended and the agent wrote no account of it")
		}
	}
	log.mu.Lock()
	defer log.mu.Unlock()
	at, ended := slices.Index(log.lines, account), slices.Index(log.lines, call)
	if ended < 0 || ended > at {
		t.Fatalf("the account was written before the line that says what the call cost: %v", log.lines)
	}
	if slices.Contains(log.lines[at+1:], account) {
		t.Fatal("the account was written twice")
	}
}
