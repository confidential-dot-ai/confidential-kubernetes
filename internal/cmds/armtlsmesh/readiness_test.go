//go:build linux

package armtlsmesh

import (
	"net/http"
	"os"
	"path/filepath"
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
