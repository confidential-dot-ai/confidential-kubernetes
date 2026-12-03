package collateral

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/google/go-tdx-guest/pcs"
	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
)

func NewCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "collateral",
		Short: "Prepare and check the generation an offline cluster verifies TDX or SEV-SNP evidence with",
	}
	root.AddCommand(
		prepareGeneration(),
		checkGeneration(),
	)
	return root
}

// capture fetches Intel responses and records each one it returns.
type capture struct {
	ctx    context.Context
	client *http.Client
	record func(address string, header http.Header, body []byte) error
}

func (c *capture) Get(name string) (map[string][]string, []byte, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, name, nil)
	if err != nil {
		return nil, nil, err
	}
	if !isIntelCollateralURL(req.URL) {
		return nil, nil, fmt.Errorf("unexpected Intel object origin %s", req.URL.Host)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("fetch Intel object %s: %s", name, resp.Status)
	}
	body, err := readObject(resp.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch Intel object %s: %w", name, err)
	}
	header := issuerChainHeaders(resp.Header)
	if err := c.record(name, header, body); err != nil {
		return nil, nil, err
	}
	return header, body, nil
}

func isIntelCollateralURL(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	return u.Host == "api.trustedservices.intel.com" || u.Host == "certificates.trustedservices.intel.com"
}

// issuerChainHeaders keeps the headers the quote verifier reads.
func issuerChainHeaders(all http.Header) http.Header {
	kept := make(http.Header)
	for _, name := range []string{
		pcs.SgxQeIdentityIssuerChainPhrase,
		pcs.SgxPckCrlIssuerChainPhrase,
		pcs.TcbInfoIssuerChainPhrase,
	} {
		if values := all.Values(name); len(values) > 0 {
			kept[name] = values
		}
	}
	return kept
}

func vendorClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: 4 * time.Second,
	}
	transport := &http.Transport{
		DialContext: dialer.DialContext,
	}
	return &http.Client{
		Timeout:       15 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func readObject(r io.Reader) ([]byte, error) {
	b, err := readutil.ReadAll(r, generation.MaxBytes)
	if errors.Is(err, readutil.ErrTooLarge) {
		return nil, fmt.Errorf("object exceeds the %d bytes a generation may hold", generation.MaxBytes)
	}
	return b, err
}
