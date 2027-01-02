package transport

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
)

const maxRedirects = 5

// ErrDigestMismatch reports fetched bytes whose SHA-256 differs from the pin.
var ErrDigestMismatch = errors.New("fetched bytes do not match the pinned SHA-256")

// redirectStatuses are the statuses WHATWG fetch follows; any other status is a final response.
var redirectStatuses = []int{
	http.StatusMovedPermanently,
	http.StatusFound,
	http.StatusSeeOther,
	http.StatusTemporaryRedirect,
	http.StatusPermanentRedirect,
}

// FetchPinned returns the bytes at rawURL only if their SHA-256 equals pin, else ErrDigestMismatch.
func (f *Fetcher) FetchPinned(ctx context.Context, rawURL string, origins []string, pin [sha256.Size]byte, maxBytes int64) ([]byte, error) {
	body, err := f.Fetch(ctx, rawURL, origins, maxBytes)
	if err != nil {
		return nil, err
	}
	if sha256.Sum256(body) != pin {
		return nil, ErrDigestMismatch
	}
	return body, nil
}

// Fetch returns the body at rawURL, refusing one over maxBytes, for a caller that authenticates it
// by a signature. Each entry of origins is "https://" and a lowercase host, plus ":port" only for a
// port other than 443. ctx bounds the whole fetch.
func (f *Fetcher) Fetch(ctx context.Context, rawURL string, origins []string, maxBytes int64) ([]byte, error) {
	hop, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("artifact URL: %w", err)
	}
	for redirects := 0; redirects <= maxRedirects; redirects++ {
		body, next, err := f.fetchHop(ctx, hop, origins, maxBytes)
		if err != nil {
			return nil, fmt.Errorf("hop %d: %w", redirects, err)
		}
		if next == nil {
			return body, nil
		}
		hop = next
	}
	return nil, fmt.Errorf("more than %d redirects", maxRedirects)
}

// fetchHop returns the body of a final response or the target of a redirect.
func (f *Fetcher) fetchHop(ctx context.Context, hop *url.URL, origins []string, maxBytes int64) ([]byte, *url.URL, error) {
	if err := checkHop(hop, origins); err != nil {
		return nil, nil, err
	}
	resp, err := f.get(ctx, hop)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if slices.Contains(redirectStatuses, resp.StatusCode) {
		next, err := resolveLocation(resp, hop)
		return nil, next, err
	}
	body, err := readArtifact(resp, maxBytes)
	return body, nil, err
}

func checkHop(hop *url.URL, origins []string) error {
	switch {
	case hop.Scheme != "https":
		return fmt.Errorf("scheme %q is not https", hop.Scheme)
	case hop.User != nil:
		return errors.New("URL carries user credentials")
	case strings.ContainsFunc(hop.Host, func(r rune) bool { return r > unicode.MaxASCII }):
		return errors.New("host is not ASCII")
	case !slices.Contains(origins, originOf(hop)):
		return fmt.Errorf("origin %q is not allowed", originOf(hop))
	}
	return nil
}

// originOf is "https://" and the lowercase host, without a ":443" suffix.
func originOf(hop *url.URL) string {
	return "https://" + strings.TrimSuffix(strings.ToLower(hop.Host), ":443")
}

func (f *Fetcher) get(ctx context.Context, hop *url.URL) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, hop.String(), nil)
	if err != nil {
		return nil, err
	}
	return f.client.Do(req)
}

// resolveLocation resolves a redirect's Location, absolute or relative, against the hop that sent it.
func resolveLocation(resp *http.Response, hop *url.URL) (*url.URL, error) {
	location := resp.Header.Get("Location")
	if location == "" {
		return nil, errors.New("redirect without a Location")
	}
	return hop.Parse(location)
}

// readArtifact returns the body of a 200 response, or readutil.ErrTooLarge when it exceeds maxBytes.
func readArtifact(resp *http.Response, maxBytes int64) ([]byte, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return readutil.ReadAll(resp.Body, maxBytes)
}
