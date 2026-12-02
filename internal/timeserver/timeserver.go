// Package timeserver is the plain NTP fallback a launch document can name for
// a site without a route to the baked NTS servers (docs/armtls.md#clock-synchronization).
// Plain NTP is unauthenticated: whoever sits on the path to a named server
// can steer the clock that trusts it.
package timeserver

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
)

// MaxServers bounds a launch document's list.
const MaxServers = 8

// Validate checks a launch document's list; field names the document key.
// Each entry is a routable IPv4 address or a lowercase DNS name, at most once.
func Validate(field string, servers []string) error {
	if len(servers) > MaxServers {
		return fmt.Errorf("%s holds %d entries, at most %d", field, len(servers), MaxServers)
	}
	seen := map[string]bool{}
	for i, server := range servers {
		if err := checkServer(server); err != nil {
			return fmt.Errorf("%s[%d] %w", field, i, err)
		}
		if seen[server] {
			return fmt.Errorf("%s names %s twice", field, server)
		}
		seen[server] = true
	}
	return nil
}

func checkServer(server string) error {
	if _, err := netip.ParseAddr(server); err == nil {
		if err := cmdsutil.ValidateRoutableIPv4(server); err != nil {
			return fmt.Errorf("%q %w", server, err)
		}
		return nil
	}
	return cmdsutil.ValidateHostname(server)
}

// ChronyDir is the directory the Trust Authority image's chrony.conf reads
// with confdir, after its own settings.
// INVARIANT: only `c8s ta time-sources` writes under it.
const ChronyDir = "/run/c8s-time"

const chronyFile = "fallback.conf"

// TimesyncdDropIn is the systemd-timesyncd drop-in worker stage writes.
// INVARIANT: only worker stage writes it.
const TimesyncdDropIn = "/run/systemd/timesyncd.conf.d/c8s-worker.conf"

// Chrony is the chrony fragment adding servers beside the image's NTS
// servers. chrony has no per-source agreement threshold, so the fragment
// lowers minsources to 1: with the NTS servers reachable they still outvote a
// fallback server that disagrees, and without them one fallback server
// updates the clock.
func Chrony(servers []string) []byte {
	var b strings.Builder
	for _, server := range servers {
		fmt.Fprintf(&b, "server %s iburst\n", server)
	}
	b.WriteString("minsources 1\n")
	return []byte(b.String())
}

// Timesyncd is the systemd-timesyncd drop-in naming servers as the worker's
// system NTP servers, tried before the image's built-in fallback list.
func Timesyncd(servers []string) []byte {
	return []byte("[Time]\nNTP=" + strings.Join(servers, " ") + "\n")
}

// WriteChrony replaces rootDir's chrony fragment: written for servers,
// removed for none.
func WriteChrony(rootDir string, servers []string) error {
	return replace(filepath.Join(rootDir, ChronyDir, chronyFile), servers, Chrony)
}

// WriteTimesyncd replaces rootDir's timesyncd drop-in: written for servers,
// removed for none.
func WriteTimesyncd(rootDir string, servers []string) error {
	return replace(filepath.Join(rootDir, TimesyncdDropIn), servers, Timesyncd)
}

// ClearTimesyncd removes rootDir's timesyncd drop-in.
func ClearTimesyncd(rootDir string) error {
	return remove(filepath.Join(rootDir, TimesyncdDropIn))
}

func replace(path string, servers []string, render func([]string) []byte) error {
	if len(servers) == 0 {
		return remove(path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, render(servers), 0o644)
}

func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
