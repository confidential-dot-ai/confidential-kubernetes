package worker

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
)

// registryMirrorDir holds containerd's per-registry host files for this boot.
// INVARIANT: the worker image's containerd config_path names it, and only
// stage writes under it.
const registryMirrorDir = "/run/c8s-registry-mirrors"

const maxRegistryMirrors = 16

// RegistryMirror sends one registry's image pulls to a mirror. Pods still
// name their images by the source registry and digest, and the NRI floor
// admits them by digest, so a mirror can only make a pull fail.
type RegistryMirror struct {
	// Registry is the <host>[:<port>] images name, such as ghcr.io.
	Registry string `yaml:"registry"`
	// Endpoint is the mirror's http or https URL. A path replaces /v2 as the
	// registry API root: http://10.0.0.10:5000/v2/ghcr.io serves ghcr.io's
	// repositories under that prefix.
	Endpoint string `yaml:"endpoint"`
}

var mirrorPath = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)

func validateRegistryMirrors(mirrors []RegistryMirror) error {
	if len(mirrors) > maxRegistryMirrors {
		return fmt.Errorf("registryMirrors holds %d entries, at most %d", len(mirrors), maxRegistryMirrors)
	}
	seen := map[string]bool{}
	for i, m := range mirrors {
		if err := checkRegistry(m.Registry); err != nil {
			return fmt.Errorf("registryMirrors[%d].registry %w", i, err)
		}
		if seen[m.Registry] {
			return fmt.Errorf("registryMirrors names %s twice", m.Registry)
		}
		seen[m.Registry] = true
		if _, err := mirrorEndpoint(m.Endpoint); err != nil {
			return fmt.Errorf("registryMirrors[%d].endpoint %w", i, err)
		}
	}
	return nil
}

// checkRegistry accepts a lowercase DNS name with an optional port.
func checkRegistry(registry string) error {
	host, port, hasPort := strings.Cut(registry, ":")
	if hasPort && !isCanonicalPort(port) {
		return fmt.Errorf("%q must name a port 1..65535 without leading zeros", registry)
	}
	return cmdsutil.ValidateHostname(host)
}

// mirrorEndpoint parses an endpoint: http or https, an explicit
// <host>:<port>, and nothing after the path.
func mirrorEndpoint(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%q is not a URL", endpoint)
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, fmt.Errorf("%q must be an http or https URL", endpoint)
	case u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		return nil, fmt.Errorf("%q must carry no userinfo, query or fragment", endpoint)
	case u.Path != "" && !mirrorPath.MatchString(u.Path):
		return nil, fmt.Errorf("%q path must be /-separated segments of letters, digits, '.', '_' and '-'", endpoint)
	}
	if err := checkAPIServer(u.Host); err != nil {
		return nil, err
	}
	return u, nil
}

// hostsTOML is containerd's host file sending registry pulls to m.
func (m RegistryMirror) hostsTOML() ([]byte, error) {
	u, err := mirrorEndpoint(m.Endpoint)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[host.%q]\n", u.String())
	b.WriteString("  capabilities = [\"pull\", \"resolve\"]\n")
	if u.Path != "" {
		b.WriteString("  override_path = true\n")
	}
	return []byte(b.String()), nil
}

func writeRegistryMirrors(rootDir string, mirrors []RegistryMirror) error {
	for _, m := range mirrors {
		data, err := m.hostsTOML()
		if err != nil {
			return err
		}
		dir := filepath.Join(rootDir, registryMirrorDir, m.Registry)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "hosts.toml"), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func clearRegistryMirrors(rootDir string) error {
	err := os.RemoveAll(filepath.Join(rootDir, registryMirrorDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
