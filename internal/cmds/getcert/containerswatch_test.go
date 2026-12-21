package getcert

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlistclient"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/attestclient"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// fakeContainersVersion stands in for the inventory's containers version. It
// swaps a package variable, so the tests that use it must not run in parallel.
func fakeContainersVersion(t *testing.T, version *string, err *error) {
	t.Helper()
	previous := fetchContainersVersionFn
	fetchContainersVersionFn = func(context.Context, config) (string, error) { return *version, *err }
	t.Cleanup(func() { fetchContainersVersionFn = previous })
}

// A pod whose main container starts late renews its unnamed leaf as soon as
// the inventory admits that container, not at the next unnamed poll.
func TestUnnamedLeafRenewsWhenTheInventoryAdmitsAContainer(t *testing.T) {
	version, fetchErr := "v1", error(nil)
	fakeContainersVersion(t, &version, &fetchErr)
	creds := publishedCredentials(t, newTestCA(t), time.Hour)
	r := newRenewer(config{RenewInterval: time.Hour, UnnamedRenewInterval: 30 * time.Second}, attestclient.Client{}, allowlistclient.Client{}, creds)
	defer r.stop()
	r.scheduleRenewal(time.Hour)

	r.renewIfContainersChanged(t.Context())
	if time.Until(r.renewDue) < 30*time.Minute {
		t.Fatal("the first read of the containers version renewed")
	}
	r.renewIfContainersChanged(t.Context())
	if time.Until(r.renewDue) < 30*time.Minute {
		t.Fatal("an unchanged containers version renewed")
	}
	version = "v2"
	r.renewIfContainersChanged(t.Context())
	if time.Until(r.renewDue) > time.Second {
		t.Fatalf("an admitted container left the renewal due in %v, want now", time.Until(r.renewDue))
	}
}

// An inventory without the route stops the watch; the unnamed fast poll
// still names the pod.
func TestContainersWatchStopsOnAnInventoryWithoutTheRoute(t *testing.T) {
	version, fetchErr := "", error(workloadclaims.ErrSandboxUnsupported)
	fakeContainersVersion(t, &version, &fetchErr)
	creds := publishedCredentials(t, newTestCA(t), time.Hour)
	r := newRenewer(config{RenewInterval: time.Hour, UnnamedRenewInterval: 30 * time.Second}, attestclient.Client{}, allowlistclient.Client{}, creds)
	defer r.stop()
	if r.containerWatch == nil {
		t.Fatal("no containers watch for an unnamed pod on a node")
	}
	r.renewIfContainersChanged(t.Context())
	if r.containerWatch != nil {
		t.Fatal("the containers watch kept polling an inventory without the route")
	}
}

// A guest has its pod-change channel, and a pod without workload claims has
// no inventory to ask.
func TestNoContainersWatchWithoutANodeInventory(t *testing.T) {
	t.Parallel()
	creds := publishedCredentials(t, newTestCA(t), time.Hour)
	for name, cfg := range map[string]config{
		"guest":              {RenewInterval: time.Hour, UnnamedRenewInterval: 30 * time.Second, guest: &GuestConfig{InstanceID: testInstanceID}},
		"no workload claims": {RenewInterval: time.Hour, UnnamedRenewInterval: 30 * time.Second, NoWorkloadClaims: true},
	} {
		r := newRenewer(cfg, attestclient.Client{}, allowlistclient.Client{}, creds)
		if r.containerWatch != nil {
			t.Errorf("%s: a containers watch was started", name)
		}
		r.stop()
	}
}

// serveContainersVersion runs the inventory's containers route on a unix
// socket, answering version() or 404 when it is empty, and points the
// package's inventory at it.
func serveContainersVersion(t *testing.T, version func() string) {
	t.Helper()
	sock := filepath.Join(testutil.SocketDir(t), "inv.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+workloadclaims.SandboxContainersPath, func(w http.ResponseWriter, _ *http.Request) {
		v := version()
		if v == "" {
			http.NotFound(w, nil)
			return
		}
		_ = json.NewEncoder(w).Encode(workloadclaims.SandboxContainersVersion{Version: v})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	old := nodeInventory.endpoint
	nodeInventory.endpoint = func() string { return "unix://" + sock }
	t.Cleanup(func() { nodeInventory.endpoint = old })
}

// The renewer reads the version from the node inventory itself, through the
// endpoint and timeout get-cert is configured with.
func TestContainersWatchReadsTheNodeInventory(t *testing.T) {
	var version atomic.Value
	version.Store("v1")
	serveContainersVersion(t, func() string { return version.Load().(string) })
	creds := publishedCredentials(t, newTestCA(t), time.Hour)
	r := newRenewer(config{RenewInterval: time.Hour, UnnamedRenewInterval: 30 * time.Second, WorkloadClaimsTimeout: 5 * time.Second}, attestclient.Client{}, allowlistclient.Client{}, creds)
	defer r.stop()
	r.scheduleRenewal(time.Hour)

	r.renewIfContainersChanged(t.Context())
	if r.containersVersion != "v1" {
		t.Fatalf("read version %q from the inventory, want v1", r.containersVersion)
	}
	version.Store("v2")
	r.renewIfContainersChanged(t.Context())
	if time.Until(r.renewDue) > time.Second {
		t.Fatalf("a changed version left the renewal due in %v, want now", time.Until(r.renewDue))
	}
	version.Store("")
	r.renewIfContainersChanged(t.Context())
	if r.containerWatch != nil {
		t.Fatal("an inventory answering 404 left the watch running")
	}
}
