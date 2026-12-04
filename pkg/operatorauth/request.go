package operatorauth

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
)

// InstanceHeader names, on every response of a single Trust Authority, the
// instance that answered: one Trust Authority process. Its operator tokens
// must carry that name as their aud claim. A replica set sends none.
const InstanceHeader = "X-C8s-TA-Instance"

// Authorizer binds an Authorization header to an HTTP method, URL path, and
// body. Signer implements it with a short-lived operator token.
type Authorizer interface {
	Authorization(method, path string, body []byte) (string, error)
}

// AudienceAuthorizer is an Authorizer that can bind its tokens to one Trust
// Authority instance. Signer implements it.
type AudienceAuthorizer interface {
	Authorizer
	WithAudience(audience string) Authorizer
}

// NewRequest constructs a request and authorizes its actual method, parsed URL
// path, and body. It owns a copy of body so later changes to the input cannot
// invalidate the token. Callers must not change the returned method, path, or
// body; content type, transport, and response handling remain their concern.
func NewRequest(ctx context.Context, method, url string, body []byte, auth Authorizer) (*http.Request, error) {
	if auth == nil {
		return nil, fmt.Errorf("operatorauth: nil Authorizer")
	}
	body = bytes.Clone(body)
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	authz, err := auth.Authorization(req.Method, req.URL.Path, body)
	if err != nil {
		return nil, fmt.Errorf("authorize request: %w", err)
	}
	req.Header.Set("Authorization", authz)
	return req, nil
}

// Do sends an operator request to the Trust Authority at the root of rawURL
// through client, with header added. It reads the instance that Trust
// Authority names (GET /operator-keys) and binds an AudienceAuthorizer to it;
// it uses any other Authorizer unchanged. When the answer is a 401 naming
// another instance, as after a restart, it sends the request once more for
// that one. The caller closes the response body.
func Do(ctx context.Context, client *http.Client, method, rawURL string, header http.Header, body []byte, auth Authorizer) (*http.Response, error) {
	instance, err := readInstance(ctx, client, rawURL)
	if err != nil {
		return nil, err
	}
	for retried := false; ; retried = true {
		req, err := NewRequest(ctx, method, rawURL, body, forInstance(auth, instance))
		if err != nil {
			return nil, err
		}
		maps.Copy(req.Header, header)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		named := resp.Header.Get(InstanceHeader)
		if retried || resp.StatusCode != http.StatusUnauthorized || named == "" || named == instance {
			return resp, nil
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		instance = named
	}
}

// readInstance is the instance the Trust Authority at the root of rawURL
// names, "" for one that names none.
func readInstance(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.ResolveReference(&url.URL{Path: "/operator-keys"}).String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("read the Trust Authority instance: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.Header.Get(InstanceHeader), nil
}

func forInstance(auth Authorizer, instance string) Authorizer {
	if a, ok := auth.(AudienceAuthorizer); ok && instance != "" {
		return a.WithAudience(instance)
	}
	return auth
}

// StatusError is a Trust Authority response whose status the call did not expect.
type StatusError struct {
	Status int    // HTTP status code
	Body   string // first 4 KiB of the response body, trimmed
}

func (e *StatusError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("server returned %d: %s", e.Status, e.Body)
	}
	return fmt.Sprintf("server returned %d", e.Status)
}

// ResponseError reads the start of resp's body into a StatusError.
func ResponseError(resp *http.Response) *StatusError {
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return &StatusError{Status: resp.StatusCode, Body: strings.TrimSpace(string(msg))}
}
