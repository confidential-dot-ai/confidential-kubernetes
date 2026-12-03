package timeserver

import (
	"fmt"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	// MaxServers distinct names, and a name of 253 characters in 63-character labels.
	var most []string
	for i := range MaxServers {
		most = append(most, fmt.Sprintf("ntp%d.site.example", i))
	}
	longest := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61)
	for _, servers := range [][]string{{"10.0.0.10", "ntp.site.example"}, most, {longest}} {
		if err := Validate("timeServers", servers); err != nil {
			t.Fatalf("valid servers refused: %v", err)
		}
	}
	for _, servers := range [][]string{
		{"127.0.0.1"},
		{"2001:db8::1"},
		{"NTP.site.example"},
		{"10.0.0.10 trust"},
		{"10.0.0.10", "10.0.0.10"},
		append(most, "ntp.other.example"),
		{longest + "a"},
	} {
		if err := Validate("timeServers", servers); err == nil {
			t.Errorf("accepted %q", servers)
		}
	}
}
