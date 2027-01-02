// Package routersettings holds the rules a router setting's value meets before
// the router serves it.
package routersettings

import (
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadname"
)

// MaxTunnelConnectionsPerClient is the largest limit nginx's limit_conn takes.
const MaxTunnelConnectionsPerClient = 65535

// MaxProxyProtocolPeers bounds the trusted PROXY peers.
const MaxProxyProtocolPeers = 64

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

// ParseProxyProtocolPeers accepts distinct IPv4 or IPv6 CIDRs, each written
// in its canonical form, none covering every address.
func ParseProxyProtocolPeers(peers []string) ([]netip.Prefix, error) {
	if len(peers) > MaxProxyProtocolPeers {
		return nil, fmt.Errorf("lists more than %d CIDRs", MaxProxyProtocolPeers)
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

// BareEmail reports whether s is one address and nothing else: no display
// name, no angle brackets, no second address.
func BareEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Address == s && addr.Name == ""
}

// ValidateACMEDirectory accepts the https URL of an ACME directory, written as
// the ACME client dials it.
func ValidateACMEDirectory(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("must be a URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("must use https")
	}
	if u.Host == "" {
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
