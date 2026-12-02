package timeserver

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestValidate(t *testing.T) {
	if err := Validate("timeServers", []string{"10.0.0.10", "ntp.site.example"}); err != nil {
		t.Fatalf("valid servers refused: %v", err)
	}
	tooMany := make([]string, MaxServers+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("10.0.0.%d", i+1)
	}
	for name, servers := range map[string][]string{
		"loopback":  {"127.0.0.1"},
		"IPv6":      {"2001:db8::1"},
		"uppercase": {"NTP.site.example"},
		"port":      {"10.0.0.10:123"},
		"option":    {"10.0.0.10 trust"},
		"empty":     {""},
		"duplicate": {"10.0.0.10", "10.0.0.10"},
		"too many":  tooMany,
	} {
		if err := Validate("timeServers", servers); err == nil {
			t.Errorf("%s: accepted %q", name, servers)
		}
	}
}

func TestWriteChronyReplacesAndRemoves(t *testing.T) {
	root := t.TempDir()
	if err := WriteChrony(root, []string{"10.0.0.10", "ntp.site.example"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, ChronyDir, chronyFile)
	want := "server 10.0.0.10 iburst\nserver ntp.site.example iburst\nminsources 1\n"
	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Fatalf("chrony fragment = %q, %v; want %q", got, err, want)
	}
	if err := WriteChrony(root, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a launch file without servers left the fragment: %v", err)
	}
}

func TestWriteTimesyncdReplacesAndClears(t *testing.T) {
	root := t.TempDir()
	if err := WriteTimesyncd(root, []string{"10.0.0.10", "10.0.0.11"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, TimesyncdDropIn)
	if got, err := os.ReadFile(path); err != nil || string(got) != "[Time]\nNTP=10.0.0.10 10.0.0.11\n" {
		t.Fatalf("timesyncd drop-in = %q, %v", got, err)
	}
	if err := ClearTimesyncd(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("ClearTimesyncd left the drop-in: %v", err)
	}
	if err := ClearTimesyncd(root); err != nil {
		t.Fatalf("ClearTimesyncd without a drop-in: %v", err)
	}
}
