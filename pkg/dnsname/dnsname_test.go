package dnsname

import (
	"errors"
	"strings"
	"testing"
)

// A certificate or a server block carries a literal lowercase DNS name, never
// an address or a pattern.
func TestValidateTakesALowercaseDNSNameOnly(t *testing.T) {
	for _, name := range []string{"api.example.com", "c8s.local", "a-b.example"} {
		if err := Validate(name); err != nil {
			t.Errorf("Validate(%q) = %v", name, err)
		}
	}
	for _, name := range []string{"", "10.0.0.1", "*.example.com", "API.example.com", "a.example.com;"} {
		if err := Validate(name); !errors.Is(err, ErrNotHostname) {
			t.Errorf("Validate(%q) = %v, want %v", name, err, ErrNotHostname)
		}
	}
	if err := Validate(strings.Repeat("a", 254)); err == nil {
		t.Error("Validate took a name over the DNS length limit")
	}
}
