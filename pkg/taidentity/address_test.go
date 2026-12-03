package taidentity

import (
	"strings"
	"testing"
)

// Where this cluster's Trust Authority serves is one host and one port: the host a name
// a client resolves or an address it dials as it stands, so a node's packet
// rules can admit the port and nothing wider.
func TestSplitAddress(t *testing.T) {
	for _, tc := range []struct {
		address string
		host    string
		port    uint16
		wants   string
	}{
		{address: "10.9.9.9:8443", host: "10.9.9.9", port: 8443},
		{address: "ta.example.org:8443", host: "ta.example.org", port: 8443},
		{address: "ta:8443", host: "ta", port: 8443},
		{address: "10.9.9.9", wants: "must be <host>:<port>"},
		{address: "ta.example.org", wants: "must be <host>:<port>"},
		{address: "10.9.9.9:0", wants: "no Trust Authority serves on"},
		{address: "10.9.9.9:https", wants: "no Trust Authority serves on"},
		{address: "10.9.9.9:70000", wants: "no Trust Authority serves on"},
		{address: "127.0.0.1:8443", host: "127.0.0.1", port: 8443},
		{address: "[2001:db8::1]:8443", wants: "must be an IPv4 address"},
		{address: "TA.example.org:8443", wants: "lowercase DNS name"},
		{address: "ta_one.example.org:8443", wants: "lowercase DNS name"},
		{address: ":8443", wants: "lowercase DNS name"},
	} {
		t.Run(tc.address, func(t *testing.T) {
			host, port, err := SplitAddress(tc.address)
			if tc.wants != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wants) {
					t.Fatalf("error = %v, want it to name %q", err, tc.wants)
				}
				return
			}
			if err != nil || host != tc.host || port != tc.port {
				t.Fatalf("host, port = %q, %d, %v; want %q, %d", host, port, err, tc.host, tc.port)
			}
		})
	}
}

// Two spellings of one host and port dial one replica, so they are one
// endpoint listed twice.
func TestValidateEndpointsComparesEndpointsAsDialled(t *testing.T) {
	if err := ValidateEndpoints([]string{"a:8443", "b:8443", "c:8443"}); err != nil {
		t.Fatalf("three distinct endpoints: %v", err)
	}
	err := ValidateEndpoints([]string{"a:8443", "a:08443", "b:8443"})
	if err == nil || !strings.Contains(err.Error(), "listed twice") {
		t.Fatalf("a:8443 beside a:08443 = %v, want it refused as listed twice", err)
	}
}
