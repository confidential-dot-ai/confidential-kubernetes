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

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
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
		err := cmdsutil.ValidateHostname(server)
		if _, parseErr := netip.ParseAddr(server); parseErr == nil {
			err = cmdsutil.ValidateRoutableIPv4(server)
		}
		if err != nil {
			return fmt.Errorf("%s[%d] %q: %w", field, i, server, err)
		}
		if slices.Index(servers, server) != i {
			return fmt.Errorf("%s names %s twice", field, server)
		}
	}
	return nil
}

// Chrony adds servers beside the image's NTS servers. chrony has no
// per-source quorum, so it lowers minsources to 1: answering NTS servers
// still outvote a disagreeing fallback, and without them one fallback sets
// the clock.
func Chrony(servers []string) []byte {
	var b strings.Builder
	for _, server := range servers {
		fmt.Fprintf(&b, "server %s iburst\n", server)
	}
	b.WriteString("minsources 1\n")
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
