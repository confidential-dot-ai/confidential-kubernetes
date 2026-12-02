package helmchart

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nodeservices"
)

// Each of the two server blocks gains a PROXY twin of its direct listener, and
// refuses an untrusted peer on it before any location runs.
func TestRouterNginxProxyProtocolListeners(t *testing.T) {
	t.Parallel()
	conf := libRouterNginxFiles(t)["nginx.conf"]
	cfg := parseNginxConfig(t, conf)
	if len(cfg.servers) != 2 {
		t.Fatalf("nginx config has %d server blocks, want the :443 and :80 pair", len(cfg.servers))
	}
	https := cfg.server(t)
	https.assertDirective(t, "listen", "8443", "ssl")
	https.assertDirective(t, "listen", "8444", "ssl", "proxy_protocol")
	http := cfg.httpServer(t)
	http.assertDirective(t, "listen", "8080")
	http.assertDirective(t, "listen", "8081", "proxy_protocol")
	for _, server := range cfg.servers {
		if got := len(server.directives["listen"]); got != 2 {
			t.Errorf("a server listens %d times, want its direct and PROXY listeners", got)
		}
	}

	cfg.http.assertDirective(t, "real_ip_header", "proxy_protocol")
	cfg.http.assertDirective(t, "include", workerRouterSettingsDir+"/proxy-protocol.conf")
	refused := cfg.mapBlock(t, `"$server_port:$trusted_proxy_peer"`, "$proxy_peer_refused")
	refused.assertDirective(t, "default", "0")
	refused.assertDirective(t, `"8444:0"`, "1")
	refused.assertDirective(t, `"8081:0"`, "1")
	if got := len(refused.directives); got != 3 {
		t.Errorf("$proxy_peer_refused has %d entries, want default and the two PROXY listeners", got)
	}
	for _, block := range cfg.all {
		for _, args := range block.directives["real_ip_header"] {
			if !slices.Equal(args, []string{"proxy_protocol"}) {
				t.Errorf("real_ip_header %v: the client address comes only from the PROXY header", args)
			}
		}
		for _, name := range []string{"set_real_ip_from", "real_ip_recursive", "allow", "deny"} {
			if got := block.directives[name]; len(got) > 0 {
				t.Errorf("nginx.conf carries %s %v", name, got)
			}
		}
	}
	for name, body := range libRouterNginxFiles(t) {
		if strings.Contains(body, "proxy_protocol_tlv") {
			t.Errorf("%s reads a PROXY v2 TLV, which the host can forge", name)
		}
	}

	if got := serverRefusals(t, conf); !slices.Equal(got, []bool{true, true}) {
		t.Errorf("servers open with the 444 refusal = %v, want both", got)
	}
}

// serverRefusals reports, per server block, whether its first block is
// `if ($proxy_peer_refused) { return 444; }`, ahead of every location.
func serverRefusals(t *testing.T, conf string) []bool {
	t.Helper()
	var lines []string
	for line := range strings.SplitSeq(conf, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			lines = append(lines, trimmed)
		}
	}
	var got []bool
	for i, line := range lines {
		if line != "server {" {
			continue
		}
		refusal := false
		for _, next := range lines[i+1:] {
			if strings.HasSuffix(next, "{") {
				refusal = next == "if ($proxy_peer_refused) {"
				break
			}
		}
		if refusal {
			at := slices.Index(lines[i+1:], "if ($proxy_peer_refused) {") + i + 1
			refusal = len(lines) > at+2 && lines[at+1] == "return 444;" && lines[at+2] == "}"
		}
		got = append(got, refusal)
	}
	return got
}

// nginx answers a request it cannot parse before the server's 444 refusal
// runs, so each error it answers that way redirects to an internal location:
// the redirect runs the refusal, and the location returns the same error.
func TestRouterNginxRefusesUnparsableRequests(t *testing.T) {
	t.Parallel()
	cfg := parseNginxConfig(t, libRouterNginxFiles(t)["nginx.conf"])
	for _, tc := range []struct {
		server *nginxBlock
		codes  []string
	}{
		{cfg.server(t), []string{"400", "405", "414", "494", "497", "501", "505"}},
		{cfg.httpServer(t), []string{"400", "405", "414", "494", "501", "505"}},
	} {
		if got := len(tc.server.directives["error_page"]); got != len(tc.codes) {
			t.Errorf("a server sets %d error pages, want one per code in %v", got, tc.codes)
		}
		for _, code := range tc.codes {
			uri := "/.well-known/c8s/unparsed/" + code
			tc.server.assertDirective(t, "error_page", code, uri)
			page := tc.server.location(t, "exact", uri)
			page.assertDirective(t, "internal")
			page.assertDirective(t, "return", code)
		}
	}
}

// The address a PROXY header names is metadata the host can forge: it feeds
// only the limit zones and the X-Real-IP and X-Forwarded-For headers, never a
// condition, an access rule or a header ta-attest binds.
func TestRouterNginxClientAddressFeedsOnlyLimitsAndForwardedHeaders(t *testing.T) {
	t.Parallel()
	conf := libRouterNginxFiles(t)["nginx.conf"]
	cfg := parseNginxConfig(t, conf)
	addressBearing := func(s string) bool {
		for _, token := range []string{"remote_addr", "x_forwarded_for", "x_real_ip", "proxy_protocol_addr", "proxy_protocol_port"} {
			if strings.Contains(s, token) {
				return true
			}
		}
		return false
	}

	zoneKeys := make(map[string]bool)
	for _, name := range []string{"limit_req_zone", "limit_conn_zone"} {
		for _, args := range cfg.http.directives[name] {
			zoneKeys[args[0]] = true
		}
	}
	limitMaps := make(map[*nginxBlock]bool)
	for key, block := range cfg.maps {
		if zoneKeys[key.target] {
			limitMaps[block] = true
		}
	}
	for _, block := range cfg.all {
		for name, uses := range block.directives {
			for _, args := range uses {
				if !slices.ContainsFunc(args, addressBearing) {
					continue
				}
				switch {
				case limitMaps[block]:
				case (name == "limit_req_zone" || name == "limit_conn_zone") && !slices.ContainsFunc(args[1:], addressBearing):
				case name == "proxy_set_header" && slices.Equal(args, []string{"X-Real-IP", "$remote_addr"}):
				case name == "proxy_set_header" && slices.Equal(args, []string{"X-Forwarded-For", "$proxy_add_x_forwarded_for"}):
				default:
					t.Errorf("%s %v reads the client address outside the limits and forwarded headers", name, args)
				}
			}
		}
	}
	for line := range strings.SplitSeq(conf, "\n") {
		if trimmed := strings.TrimSpace(line); strings.HasSuffix(trimmed, "{") && addressBearing(trimmed) {
			t.Errorf("block %q decides on the client address", trimmed)
		}
	}
	for _, block := range cfg.all {
		for _, args := range block.directives["proxy_set_header"] {
			if args[0] == "X-C8s-Connection" && !slices.Equal(args, []string{"X-C8s-Connection", "$nginx_start.$pid.$connection"}) {
				t.Errorf("X-C8s-Connection = %v, want the connection's own name", args[1:])
			}
		}
	}
}

// The cloud's fixed proxy-protocol.conf is the one a worker stages from a
// document that trusts no peer.
func TestCloudRouterTrustsNoProxyProtocolPeer(t *testing.T) {
	t.Parallel()
	staged, err := nodeservices.RouterOutputs(nodeservices.Router{})
	if err != nil {
		t.Fatal(err)
	}
	want := string(staged["router/proxy-protocol.conf"])
	if want == "" || strings.Contains(want, "set_real_ip_from") {
		t.Fatalf("the staged file for no peer = %q, want a geo block trusting none", want)
	}
	if got := cloudRouterNginxFiles(t)["proxy-protocol.conf"]; got != want {
		t.Errorf("the cloud's proxy-protocol.conf = %q, want the worker's for no peer %q", got, want)
	}
}

// The worker publishes both PROXY listeners on their own port numbers, so
// $server_port inside the pod names the listener the node received on.
func TestWorkerChartRouterPublishesTheProxyProtocolListeners(t *testing.T) {
	t.Parallel()
	out, err := helmTemplateWorker(t)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	nginx := renderedDeploymentContainer(t, out, "c8s-router", "nginx")
	services := renderedService(t, out, "c8s-router").Spec.Ports
	for name, port := range map[string]int32{"https-proxy": 8444, "http-proxy": 8081} {
		p, ok := findContainerPort(nginx, name)
		if !ok || p.ContainerPort != port || p.HostPort != port || p.Protocol != corev1.ProtocolTCP {
			t.Errorf("nginx port %s = (%+v, %v), want TCP containerPort and hostPort %d", name, p, ok, port)
		}
		if !slices.ContainsFunc(services, func(s corev1.ServicePort) bool {
			return s.Name == name && s.Port == port && s.TargetPort.StrVal == name
		}) {
			t.Errorf("router Service lacks port %d -> %s: %+v", port, name, services)
		}
	}
	published := assertRouterFrontDoorPorts(t, out, libRouterNginxFiles(t)["nginx.conf"])
	slices.Sort(published)
	if want := []int32{8080, 8081, 8443, 8444}; !slices.Equal(published, want) {
		t.Errorf("the worker router publishes %v, want %v", published, want)
	}
}
