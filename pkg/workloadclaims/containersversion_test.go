package workloadclaims

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/pathtest"
)

// growingSandbox is the caller's sandbox, whose containers the test admits
// while the inventory serves it.
type growingSandbox struct {
	mu      sync.Mutex
	digests []string
}

func (s *growingSandbox) set(digests ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.digests = digests
}

func (s *growingSandbox) SandboxForPeer(Peer) (CallerSandbox, error) {
	return CallerSandbox{SandboxID: "sandbox-1"}, nil
}

func (s *growingSandbox) DigestsForSandbox(string) ([]string, []SandboxContainer, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs := make([]SandboxContainer, 0, len(s.digests))
	for _, d := range s.digests {
		cs = append(cs, SandboxContainer{Digest: d})
	}
	return s.digests, cs, true, nil
}

// The containers version is the caller's own: it changes when the inventory
// admits another container into the sandbox and not with the order of
// admission.
func TestSandboxContainersVersion(t *testing.T) {
	t.Parallel()
	sandbox := &growingSandbox{digests: []string{digestA}}
	sock := serveTokens(t, sandbox, testSigner(t))
	read := func() string {
		t.Helper()
		version, err := FetchSandboxContainersVersion(context.Background(), "unix://"+sock, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return version
	}
	first := read()
	if again := read(); again != first {
		t.Fatalf("an unchanged sandbox reads %q then %q", first, again)
	}
	sandbox.set(digestA, digestB)
	completed := read()
	if completed == first {
		t.Fatal("a container admitted into the sandbox left the version unchanged")
	}
	sandbox.set(digestB, digestA)
	if reordered := read(); reordered != completed {
		t.Fatalf("the same containers in another order read %q, want %q", reordered, completed)
	}
}

func TestSandboxContainersVersionRefusesAnUnverifiedCaller(t *testing.T) {
	t.Parallel()
	sock := serveTokens(t, &fakeResolver{sandboxID: "sandbox-1", unprotected: true}, testSigner(t))
	if status, _ := inventoryGetRaw(t, sock, SandboxContainersPath); status != http.StatusForbidden {
		t.Fatalf("containers version for an unverified caller = %d, want 403", status)
	}
	if _, err := FetchSandboxContainersVersion(context.Background(), "unix://"+sock, 5*time.Second); !errors.Is(err, ErrSandboxRefused) {
		t.Fatalf("a refused caller reads %v, want ErrSandboxRefused", err)
	}
}

// An inventory from before the route answers 404, which the caller reads as
// the route being absent.
func TestSandboxContainersVersionUnsupported(t *testing.T) {
	t.Parallel()
	sock := filepath.Join(pathtest.SocketDir(t), "old.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+SandboxPath, func(http.ResponseWriter, *http.Request) {})
	go func() { _ = serveUntil(t.Context(), l, mux) }()
	if _, err := FetchSandboxContainersVersion(context.Background(), "unix://"+sock, 5*time.Second); !errors.Is(err, ErrSandboxUnsupported) {
		t.Fatalf("an inventory without the route = %v, want ErrSandboxUnsupported", err)
	}
}
