// Package transport fetches untrusted verifier inputs over HTTPS (TLS 1.3) from
// allowed origins and public addresses, without ambient credentials.
package transport

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

const (
	hopTimeout = 30 * time.Second
	// A release download's redirect Location is about 1 KiB.
	maxResponseHeaderBytes = 64 << 10
)

// nonPublicRanges are the destinations a dial refuses.
var nonPublicRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // this network
	netip.MustParsePrefix("10.0.0.0/8"),      // private
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT
	netip.MustParsePrefix("127.0.0.0/8"),     // loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // link-local
	netip.MustParsePrefix("172.16.0.0/12"),   // private
	netip.MustParsePrefix("192.168.0.0/16"),  // private
	netip.MustParsePrefix("224.0.0.0/3"),     // multicast, reserved, broadcast
	netip.MustParsePrefix("::/96"),           // unspecified, loopback, IPv4-compatible
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("2001::/32"),       // Teredo
	netip.MustParsePrefix("2002::/16"),       // 6to4
	netip.MustParsePrefix("fc00::/7"),        // unique local
	netip.MustParsePrefix("fe80::/10"),       // link-local
	netip.MustParsePrefix("fec0::/10"),       // site-local
	netip.MustParsePrefix("ff00::/8"),        // multicast
}

// wellKnownNAT64 addresses carry an IPv4 destination in their last four bytes.
var wellKnownNAT64 = netip.MustParsePrefix("64:ff9b::/96")

// Fetcher fetches artifacts through a client that dials only public addresses.
type Fetcher struct {
	client *http.Client
}

// NewFetcher returns a Fetcher that checks every address it dials.
func NewFetcher() *Fetcher {
	return newFetcher(guardedTransport(netip.AddrPort.Addr))
}

func newFetcher(transport http.RoundTripper) *Fetcher {
	return &Fetcher{
		client: newClient(transport),
	}
}

// newClient returns a client that hands each redirect back to the caller and bounds each hop by hopTimeout.
func newClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport:     transport,
		CheckRedirect: returnRedirectResponse,
		Timeout:       hopTimeout,
	}
}

func returnRedirectResponse(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// guardedTransport refuses each dial whose address, as mapped by addrToCheck, is not public.
func guardedTransport(addrToCheck func(netip.AddrPort) netip.Addr) *http.Transport {
	dialer := &net.Dialer{
		Control: func(_, resolvedAddress string, _ syscall.RawConn) error {
			return refuseNonPublicPeer(resolvedAddress, addrToCheck)
		},
	}
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13},
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
	}
}

// refuseNonPublicPeer runs after name resolution, on the IP address each connection attempt dials.
func refuseNonPublicPeer(resolvedAddress string, addrToCheck func(netip.AddrPort) netip.Addr) error {
	peer, err := netip.ParseAddrPort(resolvedAddress)
	if err != nil {
		return err
	}
	if addr := addrToCheck(peer); !isPublic(addr) {
		return fmt.Errorf("destination %s is not a public address", addr)
	}
	return nil
}

func isPublic(addr netip.Addr) bool {
	addr = embeddedIPv4(addr.WithZone(""))
	return addr.IsValid() && !slices.ContainsFunc(nonPublicRanges, func(r netip.Prefix) bool {
		return r.Contains(addr)
	})
}

// embeddedIPv4 returns the IPv4 address inside an IPv4-mapped or well-known NAT64 address, else addr.
func embeddedIPv4(addr netip.Addr) netip.Addr {
	if wellKnownNAT64.Contains(addr) {
		ipv6 := addr.As16()
		return netip.AddrFrom4([4]byte(ipv6[12:]))
	}
	return addr.Unmap()
}
