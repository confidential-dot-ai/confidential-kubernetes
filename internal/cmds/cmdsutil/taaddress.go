package cmdsutil

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdspin"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/taidentity"
)

// The Trust Authority endpoint document the enforcer hands an injected credential client:
// one <host>:<port>, the Trust Authority this cluster's components dial. The node writes
// it with FormatTAAddress (internal/cmds/nri-image-policy) and its clients
// read it back from workloadclaims.TAAddressPath.

// ErrNotRoutableIPv4 marks an address a node cannot publish.
var ErrNotRoutableIPv4 = errors.New("must be a unicast IPv4 address")

// FormatTAAddress renders the endpoint a node hands its clients and, after
// it, the Trust Authority replica set chain entry the node pins ("" for none).
func FormatTAAddress(address, chain string) []byte {
	return []byte(strings.TrimSpace(address+" "+chain) + "\n")
}

// ParseTAAddress reads that document's endpoint. An empty one names no
// endpoint, which is an error rather than a default: a client with no
// endpoint reaches no Trust Authority.
func ParseTAAddress(data []byte) (string, error) {
	address, _, _ := strings.Cut(strings.TrimSpace(string(data)), " ")
	if address == "" {
		return "", errors.New("names no address")
	}
	if _, _, err := taidentity.SplitAddress(address); err != nil {
		return "", err
	}
	return address, nil
}

// NodeCDSChain holds c to the Trust Authority replica set chain entry the node pins in
// its endpoint document at path (C-ID): every answer must name it. Without
// that document, or a pin in it, c is held to nothing more.
func NodeCDSChain(c *http.Client, path string) (*http.Client, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, fmt.Errorf("node policy %s: %w", path, err)
	}
	_, pin, _ := strings.Cut(strings.TrimSpace(string(data)), " ")
	return cdspin.Client(c, pin), nil
}

// TAURL is that endpoint as the base URL a client dials. Trust Authority is reached over
// armTLS, which makes https the only scheme the endpoint can carry.
func TAURL(address string) string {
	return "https://" + address
}

// TAURLAddress is the <host>:<port> a Trust Authority base URL names, which is what a
// node's packet rules and its clients need out of a measured config's URL.
func TAURLAddress(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%q must be the https URL of this cluster's Trust Authority: %w", raw, err)
	}
	if parsed.Scheme != "https" {
		return "", fmt.Errorf("%q must use https, as armTLS does", raw)
	}
	if _, _, err := taidentity.SplitAddress(parsed.Host); err != nil {
		return "", err
	}
	return parsed.Host, nil
}

// ResolveTAAddress returns the Trust Authority endpoint the node mounts at path, and
// whether it mounts one at all. resolveNodePolicy states the rule; a caller
// that is handed no endpoint and holds no --ta-url reaches no Trust Authority.
func ResolveTAAddress(path, suppliedURL string) (string, bool, error) {
	var supplied []string
	if suppliedURL != "" {
		supplied = []string{"--ta-url"}
	}
	return resolveNodePolicy(path, supplied, ParseTAAddress)
}

// ResolveTAURL is the base URL a client dials: the endpoint the node mounts
// at path, otherwise suppliedURL as it was given, and whether the node
// decided. An empty answer names no Trust Authority, which each client refuses in its own
// words.
func ResolveTAURL(path, suppliedURL string) (string, bool, error) {
	address, fromNode, err := ResolveTAAddress(path, suppliedURL)
	if err != nil {
		return "", false, err
	}
	if fromNode {
		return TAURL(address), true, nil
	}
	return suppliedURL, false, nil
}

// resolveNodePolicy returns what the node mounts at path, parsed, and whether
// there is a mount at all. The mount answer holds even when parsing or the
// caller's own arguments fail it, so a caller can say which source was short.
//
// THE RULE: while the enforcer's mount is at path, it is the only source, and
// a supplied input is an error rather than a merged or silently ignored one.
// An absent mount leaves the caller's own inputs: a chart-rendered platform
// client and the CLI have no enforcer to read. Any other error reading that
// path fails: an unreadable policy still binds the client.
//
// supplied names the inputs the caller set, for an error that says which
// argument to drop.
func resolveNodePolicy[T any](path string, supplied []string, parse func([]byte) (T, error)) (T, bool, error) {
	var none T
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return none, false, nil
	case err != nil:
		return none, true, fmt.Errorf("node policy %s: %w", path, err)
	}
	if len(supplied) > 0 {
		return none, true, fmt.Errorf("this node provides %s; remove %s", path, strings.Join(supplied, " and "))
	}
	parsed, err := parse(data)
	if err != nil {
		return none, true, fmt.Errorf("node policy %s: %w", path, err)
	}
	return parsed, true, nil
}

// ValidateRoutableIPv4 accepts a global-unicast IPv4 address, one a node can
// publish or dial.
func ValidateRoutableIPv4(raw string) error {
	_, err := routableIPv4(raw)
	return err
}

func routableIPv4(raw string) (netip.Addr, error) {
	addr, err := parseIPv4(raw)
	if err != nil {
		return netip.Addr{}, err
	}
	if !addr.IsGlobalUnicast() {
		return netip.Addr{}, ErrNotRoutableIPv4
	}
	return addr, nil
}

// isAddress reports whether host is written as an IP address, not a name.
func isAddress(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// parseIPv4 refuses an IPv4-mapped IPv6 literal: the text a document carries
// is the text a node compares.
func parseIPv4(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() {
		return netip.Addr{}, taidentity.ErrNotIPv4
	}
	return addr, nil
}
