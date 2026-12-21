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

func TestRouterNginxErrorLogAndKeepalive(t *testing.T) {
	t.Parallel()
	cfg := parseNginxConfig(t, libRouterNginxFiles(t)["nginx.conf"])

	// error_log must be crit or higher so nginx never writes request lines,
	// query strings, Host, or Referer headers from request-scoped errors.
	allowedLevels := []string{"crit", "alert", "emerg"}
	rootErrLog := cfg.root.directives["error_log"]
	if len(rootErrLog) != 1 || len(rootErrLog[0]) < 2 || !slices.Contains(allowedLevels, rootErrLog[0][1]) {
		t.Fatalf("root error_log = %v, want one directive at crit or higher", rootErrLog)
	}
	for _, block := range cfg.all {
		for _, got := range block.directives["error_log"] {
			if len(got) < 2 || !slices.Contains(allowedLevels, got[1]) {
				t.Fatalf("nested error_log = %v, want crit or higher", got)
			}
		}
	}

	// Preserve the status-only front-door refusal access log.
	if got := cfg.http.directives["access_log"]; len(got) != 1 || !slices.Equal(got[0], []string{"/dev/stdout", "front_door_status", "buffer=64k", "flush=1m", "if=$front_door_refusal"}) {
		t.Fatalf("http access_log = %v, want only the front_door_status log of refusals", got)
	}
	if got := cfg.http.directives["log_format"]; len(got) != 1 || strings.Join(got[0], " ") != `front_door_status escape=json '{"level":"info","msg":"front door response","status":$status}'` {
		t.Fatalf("log_format = %v, want only front_door_status naming $status alone", got)
	}

	// On the 8443 HTTPS server, no non-proxying location or inline return may
	// keep an attest-lb connection alive past its binding life.
	https := cfg.server(t)
	hasZeroKeepalive := func(b *nginxBlock) bool {
		return slices.ContainsFunc(b.directives["keepalive_timeout"], func(args []string) bool {
			return len(args) == 1 && args[0] == "0"
		})
	}
	hasBoundedKeepalive := func(b *nginxBlock) bool {
		return slices.ContainsFunc(b.directives["keepalive_time"], func(args []string) bool {
			return len(args) == 1 && args[0] == "1m"
		})
	}
	preflight := https.location(t, "named", "@cors_preflight")
	if !hasZeroKeepalive(preflight) {
		t.Fatalf("@cors_preflight lacks keepalive_timeout 0")
	}
	for key, loc := range https.locations {
		proxied := len(loc.directives["proxy_pass"]) > 0
		if !proxied && !hasZeroKeepalive(loc) {
			// /v1/discovery intentionally holds a connection only up to
			// keepalive_time 1m (< lbBindingLife) so a client can read the
			// allowlist on the connection whose leaf it attested.
			if key != (nginxLocationKey{match: "exact", path: "/v1/discovery"}) || !hasBoundedKeepalive(loc) {
				t.Errorf("non-proxying location %v keeps connections alive (keepalive_timeout=%v, keepalive_time=%v)",
					key, loc.directives["keepalive_timeout"], loc.directives["keepalive_time"])
			}
		}
		if hasZeroKeepalive(loc) {
			continue
		}
		// Any direct return inside a child if block on a keepalive location
		// must either be 400 (nginx closes the connection) or redirect via
		// error_page to a named location with keepalive_timeout 0.
		for _, child := range loc.children {
			for _, ret := range child.directives["return"] {
				if len(ret) == 0 || ret[0] == "400" {
					continue
				}
				code := ret[0]
				redirected := false
				for _, ep := range loc.directives["error_page"] {
					if len(ep) >= 2 && ep[0] == code {
						target := ep[len(ep)-1]
						if targetBlock, ok := https.locations[nginxLocationKey{match: "named", path: target}]; ok && hasZeroKeepalive(targetBlock) {
							redirected = true
						}
					}
				}
				if !redirected {
					t.Errorf("location %v child %q returns %v without redirecting to a keepalive_timeout 0 location", key, child.kind, ret)
				}
			}
		}
	}
}
