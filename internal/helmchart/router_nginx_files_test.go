package helmchart

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

const (
	routerNginxConfigMap = "c8s-router-nginx"
	// The directories c8s-lib's files name (c8s.routerWorkerConfigDir and
	// c8s.routerWorkerSettingsDir), which the cloud's one mount replaces.
	workerRouterConfigDir   = "/usr/lib/c8s/router-nginx"
	workerRouterSettingsDir = "/run/c8s-node/router"
)

// The cloud serves c8s-lib's nginx files, the worker image's, with its own
// mount in place of the worker's directories, and stages its own settings
// beside them.
func TestCloudRouterNginxFilesAreTheWorkerImages(t *testing.T) {
	t.Parallel()
	cloud := cloudRouterNginxFiles(t)
	lib := libRouterNginxFiles(t)
	moved := strings.NewReplacer(workerRouterConfigDir, routerConfigDir, workerRouterSettingsDir, routerConfigDir)
	for _, name := range slices.Sorted(maps.Keys(lib)) {
		if cloud[name] != moved.Replace(lib[name]) {
			t.Errorf("the cloud's %s is not c8s-lib's with %s in place of the worker's directories", name, routerConfigDir)
		}
	}
	want := append(slices.Collect(maps.Keys(lib)), "proxy-protocol.conf", "request-body.conf", "tls.conf", "tunnel-connections.conf")
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(cloud)); !slices.Equal(got, want) {
		t.Errorf("the cloud ConfigMap holds %v, want c8s-lib's files and its settings %v", got, want)
	}
}

// stub_status answers on loopback alone, which no pod port or Service
// reaches, and no server a pod port reaches serves it.
func TestRouterNginxStubStatusIsLoopbackOnly(t *testing.T) {
	t.Parallel()
	for lane, files := range map[string]func(*testing.T) map[string]string{"worker": libRouterNginxFiles, "cloud": cloudRouterNginxFiles} {
		cfg := parseNginxConfig(t, files(t)["nginx.conf"])
		if len(cfg.loopback) != 1 {
			t.Fatalf("%s: nginx has %d loopback servers, want the stub_status one", lane, len(cfg.loopback))
		}
		status := cfg.loopback[0]
		if got := status.directives["listen"]; len(got) != 1 || !slices.Equal(got[0], []string{"127.0.0.1:8804"}) {
			t.Errorf("%s: stub_status server listens on %v, want 127.0.0.1:8804 alone", lane, got)
		}
		status.location(t, "exact", "/stub_status").assertDirective(t, "stub_status")
		for _, server := range cfg.servers {
			for key, location := range server.locations {
				if _, ok := location.directives["stub_status"]; ok {
					t.Errorf("%s: location %s of a server a pod port reaches serves stub_status", lane, key.path)
				}
			}
		}
	}
}
