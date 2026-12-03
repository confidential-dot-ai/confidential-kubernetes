package collateral

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-tdx-guest/pcs"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
)

var tcbInfoName = pcs.TcbInfoURL("00a06d080000")

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCaptureRecordsIntelResponses(t *testing.T) {
	const chain = "issuer chain"
	status := http.StatusOK
	client := &http.Client{
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: status,
				Status:     http.StatusText(status),
				Header: http.Header{
					pcs.TcbInfoIssuerChainPhrase: {chain},
					"Request-Id":                 {"unrelated"},
				},
				Body: io.NopCloser(strings.NewReader("body of " + r.URL.Path)),
			}, nil
		}),
	}
	recorded := map[string]string{}
	fetch := &capture{
		ctx:    t.Context(),
		client: client,
		record: func(address string, _ http.Header, body []byte) error {
			recorded[address] = string(body)
			return nil
		},
	}
	for range 2 {
		header, body, err := fetch.Get(tcbInfoName)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != "body of /tdx/certification/v4/tcb" {
			t.Fatalf("got body %q", body)
		}
		if len(header) != 1 {
			t.Fatalf("got headers %v, want only the issuer chain", header)
		}
		if header[pcs.TcbInfoIssuerChainPhrase][0] != chain {
			t.Fatalf("got issuer chain %q, want %q", header[pcs.TcbInfoIssuerChainPhrase][0], chain)
		}
	}
	if len(recorded) != 1 || recorded[tcbInfoName] != "body of /tdx/certification/v4/tcb" {
		t.Fatalf("recorded %v, want the one response under its URL", recorded)
	}
	for _, refused := range []string{
		"https://example.com/tcb",
		"http://api.trustedservices.intel.com/tcb",
		"https://user@api.trustedservices.intel.com/tcb",
	} {
		if _, _, err := fetch.Get(refused); err == nil || !strings.Contains(err.Error(), "unexpected Intel object origin") {
			t.Errorf("%s: %v, want an origin refusal", refused, err)
		}
	}
	status = http.StatusNotFound
	if _, _, err := fetch.Get(tcbInfoName); err == nil || !strings.Contains(err.Error(), "fetch Intel object") {
		t.Fatalf("a 404 response: %v", err)
	}
}

func TestCaptureRefusesAnObjectOverWhatAGenerationHolds(t *testing.T) {
	recorded := 0
	fetch := &capture{
		ctx: t.Context(),
		client: &http.Client{
			Transport: roundTrip(func(*http.Request) (*http.Response, error) {
				oversized := bytes.NewReader(make([]byte, generation.MaxBytes+1))
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(oversized)}, nil
			}),
		},
		record: func(string, http.Header, []byte) error {
			recorded++
			return nil
		},
	}
	if _, _, err := fetch.Get(tcbInfoName); err == nil || !strings.Contains(err.Error(), "object exceeds") {
		t.Fatalf("an object over the cap: %v", err)
	}
	if recorded != 0 {
		t.Fatal("an object over the cap was recorded")
	}
}
