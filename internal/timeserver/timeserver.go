// Package timeserver is the plain, unauthenticated NTP fallback a launch
// document can name (docs/armtls.md#clock-synchronization).
package timeserver

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

const MaxServers = 8

// TimesyncdDropIn is the file worker stage writes.
const TimesyncdDropIn = "/run/systemd/timesyncd.conf.d/c8s-worker.conf"

// Validate accepts up to MaxServers distinct routable IPv4 addresses or
// lowercase DNS names.
func Validate(field string, servers []string) error {
	if len(servers) > MaxServers {
		return fmt.Errorf("%s holds more than %d entries", field, MaxServers)
	}
	for i, server := range servers {
		if err := checkServer(server); err != nil {
			return fmt.Errorf("%s[%d] %q %w", field, i, server, err)
		}
		if slices.Index(servers, server) != i {
			return fmt.Errorf("%s names %s twice", field, server)
		}
	}
	return nil
}

// checkServer accepts a routable IPv4 address or a lowercase DNS name of
// RFC 1123 labels.
func checkServer(server string) error {
	if addr, err := netip.ParseAddr(server); err == nil {
		if !addr.Is4() || !addr.IsGlobalUnicast() {
			return errors.New("must be a routable IPv4 address")
		}
		return nil
	}
	if server == "" || len(server) > 253 {
		return errors.New("must be a DNS name of 1..253 characters")
	}
	for _, label := range strings.Split(server, ".") {
		if problems := validation.IsDNS1123Label(label); len(problems) > 0 {
			return fmt.Errorf("label %q %s", label, strings.Join(problems, "; "))
		}
	}
	return nil
}

// Chrony adds servers beside the image's NTS servers, which chrony.conf marks
// trust so a fallback that disagrees with one that answers is a falseticker.
// The default authselectmode would let a fallback set the clock only while an
// NTS server answers, and chrony has no per-source quorum, so the fragment
// switches authselectmode off and lowers minsources to 1. chrony restarts to
// read it, which would reopen the makestep window to whichever source answers
// first, so the fragment forbids stepping. c8s-time-sources.service steps the
// clock once on the fragment's first load in a boot, in place of the boot-time
// window the restart cut short; from then on the clock only slews.
func Chrony(servers []string) []byte {
	var b strings.Builder
	for _, server := range servers {
		fmt.Fprintf(&b, "server %s iburst\n", server)
	}
	b.WriteString("authselectmode ignore\nminsources 1\nmakestep 1 0\n")
	return []byte(b.String())
}

// Timesyncd names servers ahead of the image's built-in ones.
func Timesyncd(servers []string) []byte {
	return []byte("[Time]\nNTP=" + strings.Join(servers, " ") + "\n")
}

// Write renders servers to path, or removes path when there are none.
func Write(path string, servers []string, render func([]string) []byte) error {
	if len(servers) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, render(servers), 0o644)
}
