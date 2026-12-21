package steps

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStarting(t *testing.T) {
	for reasons, want := range map[string]bool{
		"":                                     false,
		"\n\n":                                 false,
		"\nContainerCreating\n":                true,
		"PodInitializing\n\n":                  true,
		"CreateContainerError\n":               false,
		"\nCrashLoopBackOff\nImagePullBackOff": false,
	} {
		if got := starting(reasons); got != want {
			t.Errorf("starting(%q) = %v, want %v", reasons, got, want)
		}
	}
}

// The plugin is not stopped while a container of the scenario's pods is
// still starting: its start check would be cut short.
func TestStartsSettledWaitsForAStartInFlight(t *testing.T) {
	dir := t.TempDir()
	// kubectl answers ContainerCreating twice, then nothing.
	script := `#!/bin/sh
n=$(cat "` + dir + `/n" 2>/dev/null || echo 0)
echo $((n + 1)) > "` + dir + `/n"
[ "$n" -lt 2 ] && printf '\nContainerCreating\n'
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	w := &world{pods: map[string]*pod{
		"gamma":   {name: "gamma", namespace: "conf-1", deployed: true},
		"pending": {name: "pending", namespace: "conf-1"},
	}}
	if err := w.startsSettled(); err != nil {
		t.Fatal(err)
	}
	n, err := os.ReadFile(filepath.Join(dir, "n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(n)); got != "3" {
		t.Fatalf("kubectl called %s times, want 3: once per poll until no start is in flight", got)
	}
}

// The endpoint's log as a kind run wrote it: the first generation, then the
// renewed one.
const meshLog = `{"time":"2026-12-21T14:17:17.035627916Z","level":"INFO","msg":"starting the pod mesh endpoint"}
{"time":"2026-12-21T14:17:20.043283249Z","level":"INFO","msg":"credential generation adopted","expires":"2026-12-22T14:17:19Z"}
{"time":"2026-12-21T14:17:27.038202552Z","level":"INFO","msg":"credential generation adopted","expires":"2026-12-21T20:17:26Z"}
`

func TestAdoptedExpiry(t *testing.T) {
	if !adoptedExpiry(meshLog, `"expires":"2026-12-21T20:17:26Z"`) {
		t.Error("the renewed generation's adoption was not found")
	}
	if adoptedExpiry(meshLog, `"expires":"2026-12-21T20:17:30Z"`) {
		t.Error("a generation the endpoint did not adopt was found")
	}
	if adoptedExpiry(`{"msg":"armtls: certificate provisioned","expires":"2026-12-21T20:17:26Z"}`, `"expires":"2026-12-21T20:17:26Z"`) {
		t.Error("a line other than an adoption was taken for one")
	}
}

// After a renewal, the next sentence waits until the endpoint has adopted
// the leaf the pod holds; a pod with no endpoint waits for nothing.
func TestMeshAdoptedWaitsForTheRenewedGeneration(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "log"), []byte(meshLog), 0o600); err != nil {
		t.Fatal(err)
	}
	// kubectl serves the log without the renewed adoption twice, then all of
	// it; for any pod but "gamma" it fails, as for a pod with no endpoint.
	script := `#!/bin/sh
case "$*" in *gamma*) ;; *) exit 1 ;; esac
n=$(cat "` + dir + `/n" 2>/dev/null || echo 0)
echo $((n + 1)) > "` + dir + `/n"
if [ "$n" -lt 2 ]; then head -2 "` + dir + `/log"; else cat "` + dir + `/log"; fi
`
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	notAfter, err := time.Parse(time.RFC3339, "2026-12-21T20:17:26Z")
	if err != nil {
		t.Fatal(err)
	}
	w := &world{}
	w.meshAdopted(&pod{name: "gamma", namespace: "conf-1", leaf: &leaf{cert: &x509.Certificate{NotAfter: notAfter}}})
	n, err := os.ReadFile(filepath.Join(dir, "n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(n)); got != "3" {
		t.Fatalf("read the endpoint log %s times, want 3", got)
	}
	start := time.Now()
	w.meshAdopted(&pod{name: "plain", namespace: "conf-1", leaf: &leaf{cert: &x509.Certificate{NotAfter: notAfter}}})
	if time.Since(start) > 2*time.Second {
		t.Fatal("waited on a pod with no endpoint")
	}
}
