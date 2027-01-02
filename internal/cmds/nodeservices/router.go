package nodeservices

import (
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/spf13/pflag"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/dnsname"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadname"
)

// Router selects the router's public hostnames, front-door limits and backend
// connection reuse. Only the route manifest defines where requests may go.
type Router struct {
	Hostnames        []string `yaml:"hostnames,omitempty" json:"hostnames,omitempty"`
	ACMEEmail        string   `yaml:"acmeEmail,omitempty" json:"acme_email,omitempty"`
	ACMEDirectoryURL string   `yaml:"acmeDirectoryURL,omitempty" json:"acme_directory_url,omitempty"`
	// MaxRequestBodyBytes caps an application request body on the public
	// listener; 0 keeps DefaultMaxRequestBodyBytes.
	MaxRequestBodyBytes uint64 `yaml:"maxRequestBodyBytes,omitempty" json:"max_request_body_bytes,omitempty"`
	// MaxTunnelConnectionsPerClient caps the attest-pq tunnel requests one
	// client address may hold open; 0 keeps
	// DefaultMaxTunnelConnectionsPerClient.
	MaxTunnelConnectionsPerClient uint64 `yaml:"maxTunnelConnectionsPerClient,omitempty" json:"max_tunnel_connections_per_client,omitempty"`
	// ProxyProtocolPeers are the CIDRs of the L4 proxies whose PROXY header
	// nginx takes the client address from; empty trusts none. The address
	// feeds only rate limits and forwarded headers.
	ProxyProtocolPeers []string `yaml:"proxyProtocolPeers,omitempty" json:"proxy_protocol_peers,omitempty"`
	// LongKeepAliveWorkloads lists exact workload names whose backends
	// accept idle connections for longer than 10 seconds.
	LongKeepAliveWorkloads []string `yaml:"longKeepAliveWorkloads,omitempty" json:"long_keep_alive_workloads,omitempty"`
}

// DefaultMaxRequestBodyBytes is the router's application request body cap
// when the launch document sets none: nginx's own default, 1 MiB.
const DefaultMaxRequestBodyBytes = 1 << 20

// RequestBodyLimit is the application request body cap the router applies.
func (r Router) RequestBodyLimit() uint64 {
	if r.MaxRequestBodyBytes == 0 {
		return DefaultMaxRequestBodyBytes
	}
	return r.MaxRequestBodyBytes
}

// DefaultMaxTunnelConnectionsPerClient is the router's cap on one client
// address's open tunnel requests when the launch document sets none. A
// request holds its slot until its response ends, and one address may front
// a whole tenant of a CDN or serverless platform. At 512 full-size records
// one address holds at most half the 8 GiB tunnel body spool.
const DefaultMaxTunnelConnectionsPerClient = 512

// maxTunnelConnectionsPerClient is the largest limit nginx's limit_conn takes.
const maxTunnelConnectionsPerClient = 65535

// TunnelConnectionLimit is the per-client tunnel request cap the router
// applies.
func (r Router) TunnelConnectionLimit() uint64 {
	if r.MaxTunnelConnectionsPerClient == 0 {
		return DefaultMaxTunnelConnectionsPerClient
	}
	return r.MaxTunnelConnectionsPerClient
}

// Empty reports whether the block sets no field.
func (r Router) Empty() bool {
	return len(r.Hostnames) == 0 && r.ACMEEmail == "" && r.ACMEDirectoryURL == "" && r.MaxRequestBodyBytes == 0 &&
		r.MaxTunnelConnectionsPerClient == 0 && len(r.ProxyProtocolPeers) == 0 && len(r.LongKeepAliveWorkloads) == 0
}

// maxStagedHostnames bounds the hostnames file staging writes, and with it
// the names one certificate is ordered for.
const maxStagedHostnames = 100

// maxProxyProtocolPeers bounds the trusted PROXY peers.
const maxProxyProtocolPeers = 64

// ValidRouter is a router block staging can publish: every field has been
// checked by Validate, which is the only way to hold one.
type ValidRouter struct {
	router Router
	peers  []netip.Prefix
}

// Validate accepts a router block the baked router can serve.
func (r Router) Validate() (ValidRouter, error) {
	if len(r.Hostnames) > maxStagedHostnames {
		return ValidRouter{}, fmt.Errorf("router.hostnames lists more than %d names", maxStagedHostnames)
	}
	for _, name := range r.Hostnames {
		if err := dnsname.Validate(name); err != nil {
			return ValidRouter{}, fmt.Errorf("router.hostnames: %w", err)
		}
	}
	seen := make(map[string]bool, len(r.Hostnames))
	for _, name := range r.Hostnames {
		if seen[name] {
			return ValidRouter{}, fmt.Errorf("router.hostnames lists %q twice", name)
		}
		seen[name] = true
	}
	if len(r.Hostnames) == 0 && (r.ACMEEmail != "" || r.ACMEDirectoryURL != "") {
		return ValidRouter{}, fmt.Errorf("router.acmeEmail and router.acmeDirectoryURL require router.hostnames")
	}
	if r.ACMEEmail != "" && !bareEmail(r.ACMEEmail) {
		return ValidRouter{}, fmt.Errorf("router.acmeEmail must be a bare email address")
	}
	if r.ACMEDirectoryURL != "" {
		if err := validateACMEDirectory(r.ACMEDirectoryURL); err != nil {
			return ValidRouter{}, fmt.Errorf("router.acmeDirectoryURL %w", err)
		}
	}
	if r.MaxTunnelConnectionsPerClient > maxTunnelConnectionsPerClient {
		return ValidRouter{}, fmt.Errorf("router.maxTunnelConnectionsPerClient is over %d", maxTunnelConnectionsPerClient)
	}
	peers, err := parseProxyProtocolPeers(r.ProxyProtocolPeers)
	if err != nil {
		return ValidRouter{}, fmt.Errorf("router.proxyProtocolPeers: %w", err)
	}
	if err := ValidateLongKeepAliveWorkloads(r.LongKeepAliveWorkloads); err != nil {
		return ValidRouter{}, fmt.Errorf("router.longKeepAliveWorkloads: %w", err)
	}
	return ValidRouter{router: r, peers: peers}, nil
}

// ValidateLongKeepAliveWorkloads checks both launch documents and staged names.
func ValidateLongKeepAliveWorkloads(names []string) error {
	const maxNames = 64
	if len(names) > maxNames {
		return fmt.Errorf("lists more than %d names", maxNames)
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if !workloadname.Valid(name) {
			return fmt.Errorf("invalid workload name %q", name)
		}
		if seen[name] {
			return fmt.Errorf("lists %q twice", name)
		}
		seen[name] = true
	}
	return nil
}

// parseProxyProtocolPeers accepts distinct IPv4 or IPv6 CIDRs, each written
// in its canonical form, none covering every address.
func parseProxyProtocolPeers(peers []string) ([]netip.Prefix, error) {
	if len(peers) > maxProxyProtocolPeers {
		return nil, fmt.Errorf("lists more than %d CIDRs", maxProxyProtocolPeers)
	}
	parsed := make([]netip.Prefix, 0, len(peers))
	for _, raw := range peers {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, err
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("%q is IPv4-mapped, which no IPv4 peer matches; write it as IPv4", raw)
		}
		if canonical := p.Masked(); canonical != p || canonical.String() != raw {
			return nil, fmt.Errorf("%q is not canonical, write %q", raw, canonical.String())
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%q trusts every address", raw)
		}
		if slices.Contains(parsed, p) {
			return nil, fmt.Errorf("lists %q twice", raw)
		}
		parsed = append(parsed, p)
	}
	return parsed, nil
}

// bareEmail reports whether s is one address and nothing else: no display
// name, no angle brackets, no second address.
func bareEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Address == s && addr.Name == ""
}

// validateACMEDirectory accepts the https URL of an ACME directory, written as
// the ACME client dials it.
func validateACMEDirectory(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("must be a URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("must use https")
	}
	if u.Hostname() == "" {
		return fmt.Errorf("must name a host")
	}
	if u.User != nil {
		return fmt.Errorf("must carry no userinfo")
	}
	if u.String() != raw {
		return fmt.Errorf("must be written as it is dialled, which %q is not", u.String())
	}
	return nil
}

// BindRouterFlags binds the flags a document's router block is drafted from.
func BindRouterFlags(f *pflag.FlagSet, router *Router) {
	f.StringArrayVar(&router.Hostnames, "router-hostname", nil, "public DNS name the router serves with an ACME certificate; repeatable")
	f.StringVar(&router.ACMEEmail, "acme-email", "", "contact email for the router's ACME account (requires --router-hostname)")
	f.StringVar(&router.ACMEDirectoryURL, "acme-directory-url", "", "ACME directory URL, e.g. a staging directory for tests (requires --router-hostname; default Let's Encrypt)")
	f.Uint64Var(&router.MaxRequestBodyBytes, "router-max-request-body-bytes", 0, "largest application request body the router accepts, in bytes (default 1048576)")
	f.Uint64Var(&router.MaxTunnelConnectionsPerClient, "router-max-tunnel-connections-per-client", 0, "attest-pq tunnel requests one client address may hold open at the router (default 512, at most 65535)")
	f.StringArrayVar(&router.ProxyProtocolPeers, "router-proxy-protocol-peer", nil, "CIDR of an L4 proxy whose PROXY header the router's PROXY listeners trust for the client address; repeatable")
	f.StringArrayVar(&router.LongKeepAliveWorkloads, "router-long-keep-alive-workload", nil, "exact workload name for 10s idle connection reuse (requires a backend idle timeout above 10s, repeatable)")
}

// RouterTLSSnippetDir is where the node image installs tls-ta.conf and
// tls-acme.conf and the baked router mounts them. c8s-lib's
// c8s.routerWorkerConfigDir must equal it.
const RouterTLSSnippetDir = "/usr/lib/c8s/router-nginx"

// terminatedLines leaves an empty file empty.
func terminatedLines(s string) []byte {
	if s == "" {
		return []byte{}
	}
	return []byte(s + "\n")
}

// The router's public inputs. Staging writes every one of them, empty where
// the document sets nothing, so the router pod never waits on a file.
const (
	routerTLSOutput           = "router/tls.conf"
	routerHostnamesOutput     = "router/hostnames"
	routerACMEEmailOutput     = "router/acme-email"
	routerACMEDirectoryOutput = "router/acme-directory-url"
	routerModeOutput          = "router/front-door-mode"
	routerRequestBodyOutput   = "router/request-body.conf"
	routerTunnelConnsOutput   = "router/tunnel-connections.conf"
	routerProxyProtocolOutput = "router/proxy-protocol.conf"
	routerLongKeepAliveOutput = "router/long-keep-alive-workloads"
)

// routerOutputNames are those files, the set both RouterOutputs writes and
// staging clears.
var routerOutputNames = []string{
	routerTLSOutput,
	routerHostnamesOutput,
	routerACMEEmailOutput,
	routerACMEDirectoryOutput,
	routerModeOutput,
	routerRequestBodyOutput,
	routerTunnelConnsOutput,
	routerProxyProtocolOutput,
	routerLongKeepAliveOutput,
}

// RouterOutputs are the router's public inputs from router, a document's
// router block; the zero block is a document that sets none. It checks the
// block, so no path can publish a file nginx reads as syntax.
func RouterOutputs(router Router) (map[string][]byte, error) {
	valid, err := router.Validate()
	if err != nil {
		return nil, fmt.Errorf("staged router: %w", err)
	}
	return valid.outputs(), nil
}

// outputs are the files the router reads, from a block that passed Validate.
func (v ValidRouter) outputs() map[string][]byte {
	router := v.router
	mode := types.FrontDoorModeTA
	if len(router.Hostnames) > 0 {
		mode = types.FrontDoorModeACME
	}
	return map[string][]byte{
		// nginx includes this in its server block to pick the certificate.
		routerTLSOutput:           []byte(fmt.Sprintf("include %s/tls-%s.conf;\n", RouterTLSSnippetDir, mode)),
		routerHostnamesOutput:     terminatedLines(strings.Join(router.Hostnames, "\n")),
		routerLongKeepAliveOutput: terminatedLines(strings.Join(router.LongKeepAliveWorkloads, "\n")),
		routerACMEEmailOutput:     terminatedLines(router.ACMEEmail),
		routerACMEDirectoryOutput: terminatedLines(router.ACMEDirectoryURL),
		routerModeOutput:          []byte(string(mode) + "\n"),
		// nginx includes this in its application location.
		routerRequestBodyOutput: []byte(fmt.Sprintf("client_max_body_size %d;\n", router.RequestBodyLimit())),
		// nginx includes this in its tunnel location.
		routerTunnelConnsOutput: []byte(fmt.Sprintf("limit_conn c8s_tunnel_per_client %d;\n", router.TunnelConnectionLimit())),
		// nginx includes this at http level.
		routerProxyProtocolOutput: proxyProtocolConf(v.peers),
	}
}

// proxyProtocolConf is proxy-protocol.conf for peers: nginx takes the client
// address from the PROXY header of a TCP peer inside one of them, and sets
// $trusted_proxy_peer to 1 for such a peer. Every line is netip output, so
// no peer can carry nginx syntax.
func proxyProtocolConf(peers []netip.Prefix) []byte {
	var b strings.Builder
	for _, p := range peers {
		fmt.Fprintf(&b, "set_real_ip_from %s;\n", p)
	}
	b.WriteString("geo $realip_remote_addr $trusted_proxy_peer {\n    default 0;\n")
	for _, p := range peers {
		fmt.Fprintf(&b, "    %s 1;\n", p)
	}
	b.WriteString("}\n")
	return []byte(b.String())
}
