// Package taidentity holds the rules that name one Trust Authority: the
// endpoints a replica set serves on and the pin set that identifies its VM.
package taidentity

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/dnsname"
)

// Refusals a caller can match on.
var (
	ErrNotHostPort  = errors.New("must be <host>:<port>")
	ErrPortUnserved = errors.New("no Trust Authority serves on")
	ErrNotIPv4      = errors.New("must be an IPv4 address")
)

// SplitAddress is the host and port of the <host>:<port> this cluster's
// Trust Authority serves on: a DNS name the node resolves, or an IPv4 address it dials as
// it stands.
func SplitAddress(address string) (string, uint16, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, fmt.Errorf("%q %w: %w", address, ErrNotHostPort, err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return "", 0, fmt.Errorf("%q names port %q, which %w", address, portText, ErrPortUnserved)
	}
	if err := validateHost(host); err != nil {
		return "", 0, err
	}
	return host, uint16(port), nil
}

// ValidateEndpoints holds a Trust Authority replica set's endpoints, by slot, to the
// rule every reader of them shares: 1, 3 or 5 distinct <host>:<port>.
func ValidateEndpoints(endpoints []string) error {
	if n := len(endpoints); n != 1 && n != 3 && n != 5 {
		return fmt.Errorf("%d endpoints: a replica set has 1, 3 or 5", n)
	}
	// Compared as dialled: two spellings of one host and port are one endpoint.
	seen := map[string]string{}
	for _, endpoint := range endpoints {
		host, port, err := SplitAddress(endpoint)
		if err != nil {
			return fmt.Errorf("endpoint %w", err)
		}
		dialled := net.JoinHostPort(host, strconv.Itoa(int(port)))
		if first, ok := seen[dialled]; ok {
			return fmt.Errorf("endpoint %q is listed twice (as %q)", endpoint, first)
		}
		seen[dialled] = endpoint
	}
	return nil
}

// validateHost accepts the two things a node's clients can dial: an IPv4
// address, and a lowercase DNS name they resolve.
func validateHost(host string) error {
	if address, err := netip.ParseAddr(host); err == nil {
		if !address.Is4() {
			return fmt.Errorf("%q %w", host, ErrNotIPv4)
		}
		return nil
	}
	if err := dnsname.Validate(host); err != nil {
		return fmt.Errorf("%q must be a lowercase DNS name or an IPv4 address: %w", host, err)
	}
	return nil
}
