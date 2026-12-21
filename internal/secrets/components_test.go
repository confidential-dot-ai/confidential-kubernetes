package secrets

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

var setDeadline = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// pinnedEntry is a set entry admitting digest under the launch it pins: the
// executable, any flags, and no mount of the pod's own.
func pinnedEntry(t *testing.T, digest string, role string, argv0 string) pkgallowlist.Workload {
	t.Helper()
	return pkgallowlist.Workload{Containers: []pkgallowlist.Container{{
		Digest:  mustDigest(t, digest),
		Role:    role,
		Command: pkgallowlist.ArgvPolicy{Policy: pkgallowlist.PolicyExact, Argv: []string{argv0}},
		Args:    pkgallowlist.ArgvPolicy{Policy: pkgallowlist.PolicyAny},
		Mounts:  pkgallowlist.MountPolicy{Policy: pkgallowlist.PolicyExact},
	}}}
}

// componentSet is a set, retiring at setDeadline when retires is true, whose
// entries admit the given sidecars.
func componentSet(t *testing.T, retires bool, entries map[string]pkgallowlist.Workload) pkgallowlist.ComponentSet {
	t.Helper()
	set := pkgallowlist.ComponentSet{Entries: entries}
	if retires {
		set.Retire = &pkgallowlist.Retirement{Deadline: pkgallowlist.Deadline{Time: setDeadline}}
	}
	return set
}

func reportedSidecar(digest, role, argv0 string) workloadclaims.SandboxContainer {
	return workloadclaims.SandboxContainer{
		Digest: digest,
		Role:   role,
		Argv:   []string{argv0, "--flag"},
		Mounts: []pkgallowlist.ObservedMount{},
	}
}

// Release runs on the same membership issuance does: a pod whose component
// containers come from two sets is on neither, and its secret is refused.
func TestSecretRefusedWhenComponentContainersMixSets(t *testing.T) {
	t.Parallel()
	hn := newHarness(t)
	al, err := hn.h.Policy.Allowlist()
	if err != nil {
		t.Fatal(err)
	}
	al.Components = map[string]pkgallowlist.ComponentSet{
		"0.43.0": componentSet(t, false, map[string]pkgallowlist.Workload{
			"c8s-credentials": pinnedEntry(t, testInjected, roleCredentials, "/c8s"),
		}),
		"0.44.0": componentSet(t, false, map[string]pkgallowlist.Workload{
			"c8s-mesh": pinnedEntry(t, testMeshImg, roleMesh, "/mesh"),
		}),
	}
	hn.inv.containers = []workloadclaims.SandboxContainer{
		{Digest: testAppImg, Argv: []string{"/serve"}, Env: emptyEnv()},
		{Digest: testAppImg2, Argv: []string{"/metrics"}, Env: emptyEnv()},
		reportedSidecar(testInjected, roleCredentials, "/c8s"),
		reportedSidecar(testMeshImg, roleMesh, "/mesh"),
	}
	value := []byte("tenant-value")
	hn.seed(t, "/api/x", value)

	w := do(hn.h, hn.request(t, http.MethodGet, "/api/x"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	assertNoRelease(t, w, value)

	al.Components["0.43.0"].Entries["c8s-mesh"] = pinnedEntry(t, testMeshImg, roleMesh, "/mesh")
	admitted := hn.requestWith(t, http.MethodGet, "/api/x", hn.leaf, testSandbox, []byte("one-set"))
	if w := do(hn.h, admitted); w.Code != http.StatusOK {
		t.Fatalf("one set admitting both sidecars: status = %d, want 200; body = %s", w.Code, w.Body)
	}
}

// A pod whose component set has ended gets no secret: its sidecars are listed
// by no entry in force, whatever its workload containers match.
func TestSecretRefusedWhenTheComponentSetHasEnded(t *testing.T) {
	t.Parallel()
	hn := newHarness(t)
	al, err := hn.h.Policy.Allowlist()
	if err != nil {
		t.Fatal(err)
	}
	al.Components = map[string]pkgallowlist.ComponentSet{
		"0.43.0": componentSet(t, true, map[string]pkgallowlist.Workload{
			"c8s-mesh": pinnedEntry(t, testMeshImg, roleMesh, "/mesh"),
		}),
	}
	hn.inv.containers = []workloadclaims.SandboxContainer{
		{Digest: testAppImg, Argv: []string{"/serve"}, Env: emptyEnv()},
		{Digest: testAppImg2, Argv: []string{"/metrics"}, Env: emptyEnv()},
		reportedSidecar(testMeshImg, roleMesh, "/mesh"),
	}
	value := []byte("tenant-value")
	hn.seed(t, "/api/x", value)

	hn.h.Now = func() time.Time { return setDeadline.Add(-time.Hour) }
	if w := do(hn.h, hn.request(t, http.MethodGet, "/api/x")); w.Code != http.StatusOK {
		t.Fatalf("before the deadline: status = %d, want 200; body = %s", w.Code, w.Body)
	}

	hn.h.Now = func() time.Time { return setDeadline }
	w := do(hn.h, hn.requestWith(t, http.MethodGet, "/api/x", hn.leaf, testSandbox, []byte("ended")))
	if w.Code != http.StatusForbidden {
		t.Fatalf("at the deadline: status = %d, want 403", w.Code)
	}
	assertNoRelease(t, w, value)
}

// A grant decided under a retiring set ends with it: a request still being
// answered at the deadline asks again, and a create stores and charges nothing.
func TestGrantEndsWithTheRetiringSetItWasDecidedUnder(t *testing.T) {
	t.Parallel()
	const never = 1 << 30
	for name, tc := range map[string]struct {
		method string
		// before is how many readings of the clock precede the deadline.
		before, want int
	}{
		"release answered before the deadline":       {http.MethodGet, never, http.StatusOK},
		"release across the deadline":                {http.MethodGet, 1, http.StatusServiceUnavailable},
		"create answered before the deadline":        {http.MethodPost, never, http.StatusCreated},
		"create across the deadline at its check":    {http.MethodPost, 1, http.StatusServiceUnavailable},
		"create across the deadline as it is stored": {http.MethodPost, 2, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			hn := newHarness(t)
			al, err := hn.h.Policy.Allowlist()
			if err != nil {
				t.Fatal(err)
			}
			al.Components = map[string]pkgallowlist.ComponentSet{
				"0.43.0": componentSet(t, true, map[string]pkgallowlist.Workload{
					"c8s-mesh": pinnedEntry(t, testMeshImg, roleMesh, "/mesh"),
				}),
			}
			hn.inv.containers = []workloadclaims.SandboxContainer{
				{Digest: testAppImg, Argv: []string{"/serve"}, Env: emptyEnv()},
				{Digest: testAppImg2, Argv: []string{"/metrics"}, Env: emptyEnv()},
				reportedSidecar(testMeshImg, roleMesh, "/mesh"),
			}
			value := []byte("tenant-value")
			if tc.method == http.MethodGet {
				hn.seed(t, "/api/db", value)
			}
			readings := 0
			hn.h.Now = func() time.Time {
				if readings++; readings <= tc.before {
					return setDeadline.Add(-time.Hour)
				}
				return setDeadline
			}
			w := do(hn.h, hn.request(t, tc.method, "/api/db"))
			if w.Code != tc.want {
				t.Fatalf("status = %d after %d readings of the clock, want %d; body = %s", w.Code, readings, tc.want, w.Body)
			}
			if tc.want != http.StatusServiceUnavailable {
				return
			}
			assertNoRelease(t, w, value)
			if tc.method == http.MethodPost {
				if _, err := hn.store.Get(context.Background(), "/api/db"); !errors.Is(err, ErrNotFound) {
					t.Fatalf("the refused create left the path readable: %v", err)
				}
				if top := hn.store.TopHolders(1); len(top) != 0 {
					t.Fatalf("the refused create charged a holder: %+v", top)
				}
			}
		})
	}
}

// Release refuses a pod on an ended set, though a set in force lists its
// sidecar's image under another launch.
func TestSecretRefusedOnAnEndedSetsLaunch(t *testing.T) {
	t.Parallel()
	hn := newHarness(t)
	al, err := hn.h.Policy.Allowlist()
	if err != nil {
		t.Fatal(err)
	}
	al.Components = map[string]pkgallowlist.ComponentSet{
		"0.43.0": componentSet(t, true, map[string]pkgallowlist.Workload{
			"c8s-mesh": pinnedEntry(t, testMeshImg, roleMesh, "/mesh"),
		}),
		"0.44.0": componentSet(t, false, map[string]pkgallowlist.Workload{
			"c8s-mesh": pinnedEntry(t, testMeshImg, roleMesh, "/mesh-next"),
		}),
	}
	hn.inv.containers = []workloadclaims.SandboxContainer{
		{Digest: testAppImg, Argv: []string{"/serve"}, Env: emptyEnv()},
		{Digest: testAppImg2, Argv: []string{"/metrics"}, Env: emptyEnv()},
		reportedSidecar(testMeshImg, roleMesh, "/mesh"),
	}
	value := []byte("tenant-value")
	hn.seed(t, "/api/x", value)

	hn.h.Now = func() time.Time { return setDeadline }
	w := do(hn.h, hn.request(t, http.MethodGet, "/api/x"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	assertNoRelease(t, w, value)
}
