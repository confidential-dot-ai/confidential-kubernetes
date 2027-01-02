package nodeservices

import (
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestRouterLongKeepAliveFlags(t *testing.T) {
	var router Router
	flags := pflag.NewFlagSet("router", pflag.ContinueOnError)
	BindRouterFlags(flags, &router)
	if err := flags.Parse([]string{
		"--router-long-keep-alive-workload=api",
		"--router-long-keep-alive-workload=API",
	}); err != nil {
		t.Fatal(err)
	}
	if router.Empty() {
		t.Fatal("router with only keep-alive settings would be omitted")
	}
	outputs, err := RouterOutputs(router)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(outputs["router/long-keep-alive-workloads"]); got != "api\nAPI\n" {
		t.Fatalf("staged workloads = %q, want both exact names", got)
	}
}

func TestRouterLongKeepAliveWorkloadLimit(t *testing.T) {
	names := make([]string, 65)
	for i := range names {
		names[i] = "api-" + strconv.Itoa(i)
	}
	if err := ValidateLongKeepAliveWorkloads(names[:64]); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLongKeepAliveWorkloads(names); err == nil {
		t.Fatal("accepted 65 names")
	}
}

// A router block the baked router cannot serve is refused where it is read, so
// no staging publishes a file nginx would read as syntax.
func TestRouterValidateRefusesABlockTheRouterCannotServe(t *testing.T) {
	oneHostname := []string{"a.example.com"}
	for _, tc := range []struct {
		name   string
		router Router
		want   string
	}{
		{
			name:   "wildcard workload",
			router: Router{LongKeepAliveWorkloads: []string{"api-*"}},
			want:   "router.longKeepAliveWorkloads",
		},
		{
			name:   "workload with newline",
			router: Router{LongKeepAliveWorkloads: []string{"api\nother"}},
			want:   "router.longKeepAliveWorkloads",
		},
		{
			name:   "workload listed twice",
			router: Router{LongKeepAliveWorkloads: []string{"api", "api"}},
			want:   "twice",
		},
		{
			name:   "hostname is an address",
			router: Router{Hostnames: []string{"10.0.0.1"}},
			want:   "router.hostnames",
		},
		{
			name:   "hostname is a wildcard",
			router: Router{Hostnames: []string{"*.example.com"}},
			want:   "router.hostnames",
		},
		{
			name:   "hostname is not lowercase",
			router: Router{Hostnames: []string{"API.example.com"}},
			want:   "router.hostnames",
		},
		{
			name:   "hostname carries nginx syntax",
			router: Router{Hostnames: []string{`a.example.com; return 200 "x"`}},
			want:   "router.hostnames",
		},
		{
			name:   "hostname listed twice",
			router: Router{Hostnames: []string{"a.example.com", "a.example.com"}},
			want:   "twice",
		},
		{
			name:   "more hostnames than one certificate carries",
			router: Router{Hostnames: tooManyHostnames()},
			want:   "more than",
		},
		{
			name:   "more tunnel connections than nginx takes",
			router: Router{MaxTunnelConnectionsPerClient: 65536},
			want:   "router.maxTunnelConnectionsPerClient",
		},
		{
			name:   "acme without hostnames",
			router: Router{ACMEEmail: "ops@example.com"},
			want:   "require router.hostnames",
		},
		{
			name:   "acme directory without hostnames",
			router: Router{ACMEDirectoryURL: "https://acme.example/dir"},
			want:   "require router.hostnames",
		},
		{
			name:   "acme email with a display name",
			router: Router{Hostnames: oneHostname, ACMEEmail: "Ops <ops@example.com>"},
			want:   "router.acmeEmail",
		},
		{
			name:   "acme email in angle brackets",
			router: Router{Hostnames: oneHostname, ACMEEmail: "<ops@example.com>"},
			want:   "router.acmeEmail",
		},
		{
			name:   "acme directory over http",
			router: Router{Hostnames: oneHostname, ACMEDirectoryURL: "http://acme.example/dir"},
			want:   "must use https",
		},
		{
			name:   "acme directory without a host",
			router: Router{Hostnames: oneHostname, ACMEDirectoryURL: "https:///dir"},
			want:   "must name a host",
		},
		{
			name:   "acme directory naming only a port",
			router: Router{Hostnames: oneHostname, ACMEDirectoryURL: "https://:8443/dir"},
			want:   "must name a host",
		},
		{
			name:   "acme directory with userinfo",
			router: Router{Hostnames: oneHostname, ACMEDirectoryURL: "https://u:p@acme.example/dir"},
			want:   "no userinfo",
		},
		{
			name:   "acme directory holding a space",
			router: Router{Hostnames: oneHostname, ACMEDirectoryURL: "https://acme.example/di r"},
			want:   "as it is dialled",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.router.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want %q", err, tc.want)
			}
			if _, err := RouterOutputs(tc.router); err == nil {
				t.Fatal("a refused block produced router inputs")
			}
		})
	}
}

// A trusted PROXY peer renders into nginx text, so only a distinct canonical
// CIDR narrower than everything passes.
func TestRouterValidateProxyProtocolPeers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		peers []string
		want  string // empty: accepted
	}{
		{name: "none", peers: nil},
		{name: "ipv4", peers: []string{"10.0.0.0/8", "192.0.2.7/32"}},
		{name: "ipv6", peers: []string{"2001:db8::/32", "2001:db8:1::5/128"}},
		{name: "as many as allowed", peers: proxyPeers(maxProxyProtocolPeers)},
		{name: "too many", peers: proxyPeers(maxProxyProtocolPeers + 1), want: "more than 64"},
		{name: "host bits set", peers: []string{"10.1.2.3/8"}, want: `write "10.0.0.0/8"`},
		{name: "ipv6 not compressed", peers: []string{"2001:0db8::/32"}, want: `write "2001:db8::/32"`},
		{name: "ipv6 upper case", peers: []string{"2001:DB8::/32"}, want: `write "2001:db8::/32"`},
		{name: "bare address", peers: []string{"10.0.0.1"}, want: "router.proxyProtocolPeers"},
		{name: "every ipv4 address", peers: []string{"0.0.0.0/0"}, want: "every address"},
		{name: "every ipv6 address", peers: []string{"::/0"}, want: "every address"},
		{name: "listed twice", peers: []string{"10.0.0.0/8", "10.0.0.0/8"}, want: "twice"},
		{name: "garbage", peers: []string{"proxy.example.com"}, want: "router.proxyProtocolPeers"},
		{name: "empty", peers: []string{""}, want: "router.proxyProtocolPeers"},
		{name: "include injection", peers: []string{"10.0.0.0/8; include /etc/passwd"}, want: "router.proxyProtocolPeers"},
		{name: "block injection", peers: []string{"10.0.0.0/8 1; } server { listen 9000; "}, want: "router.proxyProtocolPeers"},
		{name: "newline injection", peers: []string{"10.0.0.0/8\nset_real_ip_from 0.0.0.0/0"}, want: "router.proxyProtocolPeers"},
		{name: "ipv4-mapped", peers: []string{"::ffff:10.0.0.0/104"}, want: "IPv4-mapped"},
		{name: "ipv4-mapped in hex", peers: []string{"::ffff:a00:0/104"}, want: "IPv4-mapped"},
		{name: "zone", peers: []string{"fe80::/64%eth0"}, want: "router.proxyProtocolPeers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := Router{ProxyProtocolPeers: tc.peers}
			_, err := router.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Validate(%q) = %v, want nil", tc.peers, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate(%q) = %v, want an error containing %q", tc.peers, err, tc.want)
			}
			if _, err := RouterOutputs(router); err == nil {
				t.Fatal("a refused block produced router inputs")
			}
		})
	}
}

// proxyPeers are n distinct /32 CIDRs.
func proxyPeers(n int) []string {
	peers := make([]string, n)
	for i := range peers {
		peers[i] = "192.0.2." + strconv.Itoa(i) + "/32"
	}
	return peers
}

// The blocks a document may carry: none at all, body limit only, and the full
// ACME front door.
func TestRouterValidateTakesTheBlocksADocumentCarries(t *testing.T) {
	for _, router := range []Router{
		{},
		{MaxRequestBodyBytes: 64 << 20},
		{MaxTunnelConnectionsPerClient: 65535},
		{ProxyProtocolPeers: []string{"10.0.0.0/8"}},
		{
			Hostnames:        []string{"candidate.api.example.com", "api.example.com"},
			ACMEEmail:        "ops@example.com",
			ACMEDirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		},
	} {
		if _, err := router.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v", router, err)
		}
	}
}

// The body limit a document sets is what the router applies; a document that
// sets none gets nginx's own default.
func TestRouterRequestBodyLimit(t *testing.T) {
	if got := (Router{}).RequestBodyLimit(); got != DefaultMaxRequestBodyBytes {
		t.Errorf("limit without a document value = %d, want %d", got, DefaultMaxRequestBodyBytes)
	}
	if got := (Router{MaxRequestBodyBytes: 64 << 20}).RequestBodyLimit(); got != 64<<20 {
		t.Errorf("limit = %d, want the document's", got)
	}
}

// The tunnel connection cap a document sets is what the router applies; a
// document that sets none gets the default.
func TestRouterTunnelConnectionLimit(t *testing.T) {
	if got := (Router{}).TunnelConnectionLimit(); got != DefaultMaxTunnelConnectionsPerClient {
		t.Errorf("limit without a document value = %d, want %d", got, DefaultMaxTunnelConnectionsPerClient)
	}
	if got := (Router{MaxTunnelConnectionsPerClient: 64}).TunnelConnectionLimit(); got != 64 {
		t.Errorf("limit = %d, want the document's", got)
	}
}

// tooManyHostnames is one more name than a staged hostnames file carries.
func tooManyHostnames() []string {
	names := make([]string, maxStagedHostnames+1)
	for i := range names {
		names[i] = "h" + strconv.Itoa(i) + ".example.com"
	}
	return names
}
