// Package registrymirror sends a measured guest's image pulls for named
// registries to mirrors, for a site that cannot reach those registries. A
// launch document carries the list; its stage writes containerd host files.
package registrymirror

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

// Dir holds containerd's per-registry host files for this boot.
// INVARIANT: the node images' containerd config_path names it, and only a
// launch document's stage writes under it.
const Dir = "/run/c8s-registry-mirrors"

// MaxMirrors bounds a launch document's list.
const MaxMirrors = 16

// MaxCACertificateSize bounds one mirror's CA certificate PEM.
const MaxCACertificateSize = 16 * 1024

// caFile is the CA certificate's name beside a mirror's hosts.toml.
const caFile = "ca.crt"

// Mirror sends one registry's image pulls to a mirror. Pods still name their
// images by the source registry and digest, and the NRI floor admits them by
// digest, so a mirror can only make a pull fail.
//
// containerd sends a pod's pull secret for the source registry to the mirror
// when the mirror asks for credentials, so a mirror's operator is trusted
// with those secrets.
type Mirror struct {
	// Registry is the <host>[:<port>] images name, such as ghcr.io.
	Registry string `yaml:"registry" json:"registry"`
	// Endpoint is the mirror's https URL. A path replaces /v2 as the
	// registry API root: https://10.0.0.10:5000/v2/ghcr.io serves ghcr.io's
	// repositories under that prefix.
	Endpoint string `yaml:"endpoint" json:"endpoint"`
	// CACertificate, when set, holds PEM CA certificates the mirror's serving
	// certificate may chain to, beside the system roots.
	CACertificate string `yaml:"caCertificate,omitempty" json:"caCertificate,omitempty"`
}

var endpointPath = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)

// Validate checks a launch document's list; field names the document key.
func Validate(field string, mirrors []Mirror) error {
	if len(mirrors) > MaxMirrors {
		return fmt.Errorf("%s holds %d entries, at most %d", field, len(mirrors), MaxMirrors)
	}
	seen := map[string]bool{}
	for i, m := range mirrors {
		if err := checkRegistry(m.Registry); err != nil {
			return fmt.Errorf("%s[%d].registry %w", field, i, err)
		}
		if seen[m.Registry] {
			return fmt.Errorf("%s names %s twice", field, m.Registry)
		}
		seen[m.Registry] = true
		if _, err := parseEndpoint(m.Endpoint); err != nil {
			return fmt.Errorf("%s[%d].endpoint %w", field, i, err)
		}
		if m.CACertificate != "" {
			if err := checkCACertificate(m.CACertificate); err != nil {
				return fmt.Errorf("%s[%d].caCertificate %w", field, i, err)
			}
		}
	}
	return nil
}

// ParseFlags reads <registry>=<url> flag values into entries, and
// <registry>=<file> values naming each one's CA certificate PEM; Validate
// checks them.
func ParseFlags(values, caValues []string) ([]Mirror, error) {
	var mirrors []Mirror
	index := map[string]int{}
	for _, value := range values {
		registry, endpoint, ok := strings.Cut(value, "=")
		if !ok {
			return nil, fmt.Errorf("%q must be <registry>=<url>", value)
		}
		index[registry] = len(mirrors)
		mirrors = append(mirrors, Mirror{Registry: registry, Endpoint: endpoint})
	}
	for _, value := range caValues {
		registry, path, ok := strings.Cut(value, "=")
		if !ok {
			return nil, fmt.Errorf("CA %q must be <registry>=<file>", value)
		}
		i, ok := index[registry]
		if !ok {
			return nil, fmt.Errorf("CA %q names no mirrored registry", value)
		}
		if mirrors[i].CACertificate != "" {
			return nil, fmt.Errorf("CA for %s given twice", registry)
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("CA for %s: %w", registry, err)
		}
		data, err := readutil.ReadAll(f, MaxCACertificateSize)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("CA for %s: %w", registry, err)
		}
		mirrors[i].CACertificate = string(data)
	}
	return mirrors, nil
}

// checkRegistry accepts a lowercase DNS name with an optional port.
func checkRegistry(registry string) error {
	host, port, hasPort := strings.Cut(registry, ":")
	if hasPort && !canonicalPort(port) {
		return fmt.Errorf("%q must name a port 1..65535 without leading zeros", registry)
	}
	return checkHostname(host)
}

// parseEndpoint accepts https, an explicit <host>:<port> whose host is a DNS
// name or a routable IPv4 address, and nothing after the path. Plain http is
// refused: the host and network are untrusted, and containerd hands a
// mirror that asks for them the source registry's pull credentials.
func parseEndpoint(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%q is not a URL", endpoint)
	case u.Scheme != "https":
		return nil, fmt.Errorf("%q must be an https URL", endpoint)
	case u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		return nil, fmt.Errorf("%q must carry no userinfo, query or fragment", endpoint)
	case u.Path != "" && !endpointPath.MatchString(u.Path):
		return nil, fmt.Errorf("%q path must be /-separated segments of letters, digits, '.', '_' and '-'", endpoint)
	}
	host, port, ok := strings.Cut(u.Host, ":")
	if !ok || !canonicalPort(port) {
		return nil, fmt.Errorf("%q must name a port 1..65535 without leading zeros", endpoint)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is4() || !addr.IsGlobalUnicast() {
			return nil, fmt.Errorf("%q host must be a routable IPv4 address", endpoint)
		}
		return u, nil
	}
	if err := checkHostname(host); err != nil {
		return nil, fmt.Errorf("%q host %w", endpoint, err)
	}
	return u, nil
}

// checkCACertificate accepts one or more PEM CERTIFICATE blocks and nothing
// else, so the file stage writes holds only trust anchors.
func checkCACertificate(text string) error {
	if len(text) > MaxCACertificateSize {
		return fmt.Errorf("is %d bytes, at most %d", len(text), MaxCACertificateSize)
	}
	rest := strings.TrimSpace(text)
	if rest == "" {
		return errors.New("must hold a PEM block")
	}
	for rest != "" {
		if !strings.HasPrefix(rest, "-----BEGIN ") {
			return errors.New("must hold only PEM CERTIFICATE blocks")
		}
		block, after := pem.Decode([]byte(rest))
		switch {
		case block == nil:
			return errors.New("must hold only PEM CERTIFICATE blocks")
		case block.Type != "CERTIFICATE":
			return fmt.Errorf("must hold PEM CERTIFICATE blocks, not %s", block.Type)
		case len(block.Headers) != 0:
			return errors.New("must carry no PEM headers")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("must hold X.509 certificates: %w", err)
		}
		rest = strings.TrimSpace(string(after))
	}
	return nil
}

// Describe is the entry as a person accepting a document reads it: the
// registry, the mirror and the SHA-256 of each CA certificate it trusts
// beside the system roots.
func (m Mirror) Describe() string {
	text := m.Registry + " -> " + m.Endpoint
	var sums []string
	for rest := []byte(m.CACertificate); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		sums = append(sums, certutil.CertFingerprint(block.Bytes))
	}
	if len(sums) > 0 {
		text += " (CA SHA-256 " + strings.Join(sums, ", ") + ")"
	}
	return text
}

// checkHostname accepts a lowercase DNS name of RFC 1123 labels.
func checkHostname(name string) error {
	if name == "" || len(name) > 253 {
		return fmt.Errorf("%q must be a DNS name of 1..253 characters", name)
	}
	for _, label := range strings.Split(name, ".") {
		if problems := validation.IsDNS1123Label(label); len(problems) > 0 {
			return fmt.Errorf("%q label %q %s", name, label, strings.Join(problems, "; "))
		}
	}
	return nil
}

func canonicalPort(text string) bool {
	port, err := strconv.ParseUint(text, 10, 16)
	return err == nil && port >= 1 && !strings.HasPrefix(text, "0")
}

// hostsTOML is containerd's host file sending a registry's pulls to m. The
// mirror serves pulls by digest only: a tag never resolves through it, so it
// cannot choose which image a name means. No skip_verify is ever written.
func (m Mirror) hostsTOML() ([]byte, error) {
	u, err := parseEndpoint(m.Endpoint)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[host.%q]\n", u.String())
	b.WriteString("  capabilities = [\"pull\"]\n")
	if m.CACertificate != "" {
		fmt.Fprintf(&b, "  ca = %q\n", caFile)
	}
	if u.Path != "" {
		b.WriteString("  override_path = true\n")
	}
	return []byte(b.String()), nil
}

// Write writes one host file per mirror under rootDir's Dir, with its CA
// certificate beside it.
func Write(rootDir string, mirrors []Mirror) error {
	for _, m := range mirrors {
		data, err := m.hostsTOML()
		if err != nil {
			return err
		}
		dir := filepath.Join(rootDir, Dir, m.Registry)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if m.CACertificate != "" {
			if err := checkCACertificate(m.CACertificate); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, caFile), []byte(m.CACertificate), 0o644); err != nil {
				return err
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "hosts.toml"), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Clear removes every host file under rootDir's Dir.
func Clear(rootDir string) error {
	err := os.RemoveAll(filepath.Join(rootDir, Dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
