package taconn

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"

	"github.com/spf13/pflag"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/attestclient"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

// MeshCAGate is the --mesh-ca / --force pair every command that writes a value
// into the Trust Authority secret store carries. armTLS proves the peer is a TEE running a
// pinned build; a launch measurement does not distinguish instances running the
// same node image. The mesh CA key is generated per Trust Authority and is the anchor that
// `c8s verify --mesh-ca` and every workload already hold.
type MeshCAGate struct {
	// What names the value being written ("secret", "volume key") in the
	// refusal and the --force warning.
	What string
	// ForceNote, if set, is appended to the --force help.
	ForceNote string

	Bundle string
	Force  bool
}

// ErrMeshCAMismatch marks a refusal because Trust Authority served a mesh CA outside the
// pinned bundle, as opposed to one where the CA could not be read or checked.
var ErrMeshCAMismatch = errors.New("the Trust Authority serves a mesh CA that is not in --mesh-ca")

// BindFlags registers --mesh-ca and --force on a write subcommand.
func (g *MeshCAGate) BindFlags(f *pflag.FlagSet) {
	force := "write the " + g.what() + " without checking the Trust Authority mesh CA against --mesh-ca"
	if g.ForceNote != "" {
		force += ". " + g.ForceNote
	}
	f.StringVar(&g.Bundle, "mesh-ca", "", "PEM bundle of the mesh CA this Trust Authority must serve; the same anchor 'c8s verify --mesh-ca' takes. Required unless --force")
	f.BoolVar(&g.Force, "force", false, force)
}

// Precheck runs the part of the gate that needs no Trust Authority: the flags name a bundle
// (or --force), and the bundle holds certificates. A command with expensive work
// before its write runs this first, so a missing flag costs nothing.
func (g *MeshCAGate) Precheck(rawURL string) error {
	if exempt(rawURL) || g.Force {
		return nil
	}
	_, err := g.pinned()
	return err
}

// Check refuses a write whose Trust Authority is not pinned to an operator-held mesh CA.
// A plaintext endpoint is exempt for the same reason it is exempt from the
// measurement pin: --insecure has already announced that nothing about the peer
// is authenticated, and /ca fetched over it would be the host's answer anyway.
//
// INVARIANT: hc is the client from Options.HTTPClient that then carries the
// write. Every request on it reaches one Trust Authority (see the package doc), so the CA
// compared is the CA of the Trust Authority that receives the value, not of whatever
// answered an earlier connection.
func (g *MeshCAGate) Check(ctx context.Context, stderr io.Writer, hc *http.Client, rawURL string) error {
	if exempt(rawURL) {
		return nil
	}
	if g.Force {
		fmt.Fprintf(stderr,
			"warning: --force: writing this %s without checking the Trust Authority mesh CA. An attested peer at this address that is not your Trust Authority receives the value.\n", g.what())
		return nil
	}
	pinned, err := g.pinned()
	if err != nil {
		return err
	}
	served, err := fetchCA(ctx, hc, rawURL)
	if err != nil {
		return err
	}
	if len(served) == 0 {
		return fmt.Errorf("the Trust Authority served no certificate at /ca, so its mesh CA cannot be checked against --mesh-ca")
	}
	for _, cert := range served {
		if !pinned[string(cert.Raw)] {
			return fmt.Errorf(
				"%w: the Trust Authority at %s is not the Trust Authority that issued your workloads' certificates (--mesh-ca %s), "+
					"and a %s written here would be released to whatever it admits", ErrMeshCAMismatch, rawURL, g.Bundle, g.what())
		}
	}
	return nil
}

func (g *MeshCAGate) pinned() (map[string]bool, error) {
	if g.Bundle == "" {
		return nil, fmt.Errorf(
			"refusing to write a %s to a Trust Authority whose mesh CA is not pinned: --measurements proves the peer is an attested build, "+
				"but nodes can boot that same build, so it does not prove the peer is your Trust Authority. "+
				"Pass --mesh-ca <bundle.pem> (the anchor you pass to 'c8s verify --mesh-ca'), or --force to write without it", g.what())
	}
	return pinnedCerts(g.Bundle)
}

func (g *MeshCAGate) what() string {
	if g.What == "" {
		return "value"
	}
	return g.What
}

func exempt(rawURL string) bool {
	u, err := url.Parse(rawURL)
	return err == nil && u.Scheme == "http"
}

// pinnedCerts reads the operator's bundle into a set keyed by raw DER. Identity
// is compared on the encoded certificate, not on a parsed field, so nothing in
// the comparison depends on how a certificate is interpreted.
func pinnedCerts(path string) (map[string]bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read --mesh-ca: %w", err)
	}
	certs, err := certutil.ParsePEMCertificates(raw)
	if errors.Is(err, certutil.ErrNoCertificates) {
		return nil, fmt.Errorf("--mesh-ca %s contains no PEM certificates", path)
	}
	if err != nil {
		return nil, fmt.Errorf("--mesh-ca %s: PEM CERTIFICATE block does not parse: %w", path, err)
	}
	out := make(map[string]bool, len(certs))
	for _, cert := range certs {
		out[string(cert.Raw)] = true
	}
	return out, nil
}

// fetchCA reads Trust Authority's mesh CA chain over hc with the client `c8s ta ca` uses,
// so the two read /ca alike.
func fetchCA(ctx context.Context, hc *http.Client, baseURL string) ([]*x509.Certificate, error) {
	raw, err := attestclient.NewClientWithHTTP(baseURL, hc).MeshCA(ctx)
	var status *attestclient.StatusError
	switch {
	case errors.As(err, &status):
		return nil, fmt.Errorf("the Trust Authority returned %d for /ca, so its mesh CA cannot be checked against --mesh-ca", status.Status)
	case err != nil:
		return nil, fmt.Errorf("fetch the Trust Authority mesh CA: %w", err)
	}
	certs, err := certutil.ParsePEMCertificates(raw)
	if errors.Is(err, certutil.ErrNoCertificates) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the Trust Authority /ca: PEM CERTIFICATE block does not parse: %w", err)
	}
	return certs, nil
}
