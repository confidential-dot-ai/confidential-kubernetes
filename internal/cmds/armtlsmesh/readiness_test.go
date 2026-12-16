//go:build linux

package armtlsmesh

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/credvolume"
)

// recordExpectedWorkload writes the expectation get-cert records for a pod
// carrying confidential.ai/cw.
func recordExpectedWorkload(t *testing.T, volume meshVolume, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(volume.dir, credvolume.ExpectedWorkloadName), []byte(name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The router refuses a backend whose leaf names no workload, so a pod that
// expects a name is not Ready until its leaf carries that name.
func TestReadyWaitsForTheExpectedWorkload(t *testing.T) {
	ca := newMeshCA(t, time.Hour)
	volume := testVolume(t)
	app := startEchoServer(t, nil)
	endpoint, listeners := startTestEndpoint(t, volume, testPodAddress, app.addr())
	recordExpectedWorkload(t, volume, "gateway")

	publishSet(t, volume, ca.issue(t, leafSpec{}))
	endpoint.credentials.reload(time.Now())
	assertProbe(t, listeners, "/readyz", http.StatusServiceUnavailable)

	publishSet(t, volume, ca.issue(t, leafSpec{workload: "gateway-subset"}))
	endpoint.credentials.reload(time.Now())
	assertProbe(t, listeners, "/readyz", http.StatusServiceUnavailable)

	publishSet(t, volume, ca.issue(t, leafSpec{workload: "gateway"}))
	endpoint.credentials.reload(time.Now())
	assertProbe(t, listeners, "/readyz", http.StatusOK)
}

// A pod for which get-cert records no expectation, as for one without
// confidential.ai/cw or with a get-cert from before the record, stays Ready
// on an unnamed leaf.
func TestReadyOnAnUnnamedLeafWithoutAnExpectation(t *testing.T) {
	ca := newMeshCA(t, time.Hour)
	volume := testVolume(t)
	app := startEchoServer(t, nil)
	endpoint, listeners := startTestEndpoint(t, volume, testPodAddress, app.addr())

	publishSet(t, volume, ca.issue(t, leafSpec{}))
	endpoint.credentials.reload(time.Now())
	assertProbe(t, listeners, "/readyz", http.StatusOK)
}

// The record sits beside the generation pointer, so a reader that predates it,
// such as an older mesh endpoint, reads the published set unchanged.
func TestTheExpectationLeavesThePublishedSetUnchanged(t *testing.T) {
	ca := newMeshCA(t, time.Hour)
	volume := testVolume(t)
	set := ca.issue(t, leafSpec{})
	publishSet(t, volume, set)
	recordExpectedWorkload(t, volume, "gateway")
	read, err := volume.Read()
	if err != nil {
		t.Fatal(err)
	}
	if string(read.ChainPEM) != string(set.ChainPEM) || string(read.KeyPEM) != string(set.KeyPEM) || string(read.CAPEM) != string(set.CAPEM) {
		t.Fatal("the published set read differently beside an expectation record")
	}
	if got, err := volume.ExpectedWorkload(); err != nil || got != "gateway" {
		t.Fatalf("ExpectedWorkload() = %q, %v, want gateway", got, err)
	}
}

func TestReleaseReadinessProbesFollowMarkers(t *testing.T) {
	for _, tc := range []struct {
		path, otherPath string
		marker          credvolume.ReadyMarker
		unready         string
	}{
		{"/secret-readyz", "/volume-readyz", credvolume.SecretsReady, "secrets not ready"},
		{"/volume-readyz", "/secret-readyz", credvolume.VolumesReady, "volumes not ready"},
	} {
		t.Run(string(tc.marker), func(t *testing.T) {
			volume := testVolume(t)
			app := startEchoServer(t, nil)
			_, listeners := startTestEndpoint(t, volume, testPodAddress, app.addr())
			base := "http://" + listeners.probes.Addr().String()

			if status, body := probe(t, base, tc.path); status != http.StatusServiceUnavailable || strings.TrimSpace(body) != tc.unready {
				t.Fatalf("before mark: GET %s = %d %q", tc.path, status, body)
			}
			if err := credvolume.MarkReady(volume.dir, tc.marker); err != nil {
				t.Fatal(err)
			}
			assertProbe(t, listeners, tc.path, http.StatusOK)
			assertProbe(t, listeners, tc.otherPath, http.StatusServiceUnavailable)
			if err := credvolume.ClearReady(volume.dir, tc.marker); err != nil {
				t.Fatal(err)
			}
			assertProbe(t, listeners, tc.path, http.StatusServiceUnavailable)
		})
	}
}

func TestReleaseReadinessProbesRejectSymlinksAndErrors(t *testing.T) {
	volume := testVolume(t)
	app := startEchoServer(t, nil)
	_, listeners := startTestEndpoint(t, volume, testPodAddress, app.addr())

	target := filepath.Join(volume.dir, "real")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(volume.dir, string(credvolume.SecretsReady))); err != nil {
		t.Fatal(err)
	}
	assertProbe(t, listeners, "/secret-readyz", http.StatusServiceUnavailable)

	missing := filepath.Join(t.TempDir(), "absent-secret-dir")
	vol, err := credvolume.For(filepath.Join(missing, "tls.crt"), filepath.Join(missing, "tls.key"), filepath.Join(missing, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	ep := &podEndpoint{credentials: &credentials{volume: vol, logger: discardLogger()}, logger: discardLogger()}
	handler := ep.handleMarkerReady(credvolume.SecretsReady, "secrets not ready")

	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodGet, "/secret-readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || strings.TrimSpace(rec.Body.String()) != "initializing" {
		t.Fatalf("before init: %d %q", rec.Code, rec.Body.String())
	}
	ep.initialized.Store(true)
	rec = httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodGet, "/secret-readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || strings.TrimSpace(rec.Body.String()) != "secrets not ready" {
		t.Fatalf("missing dir: %d %q", rec.Code, rec.Body.String())
	}
}
