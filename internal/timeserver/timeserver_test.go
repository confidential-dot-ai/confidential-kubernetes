package timeserver

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	if err := Validate("timeServers", []string{"10.0.0.10", "ntp.site.example"}); err != nil {
		t.Fatalf("valid servers refused: %v", err)
	}
	for _, servers := range [][]string{
		{"127.0.0.1"},
		{"2001:db8::1"},
		{"NTP.site.example"},
		{"10.0.0.10 trust"},
		{"10.0.0.10", "10.0.0.10"},
		strings.Fields(strings.Repeat("a.example ", MaxServers+1)),
	} {
		if err := Validate("timeServers", servers); err == nil {
			t.Errorf("accepted %q", servers)
		}
	}
}
