package attestv2_test

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/attestv2"
)

func TestRequestSchemaVectors(t *testing.T) {
	for _, c := range vectorsOfSchema(t, "attest-request.schema.json", 6) {
		t.Run(c.Name, func(t *testing.T) {
			want := expectedBool(t, c)
			if err := decodeRequest(c.Input); (err == nil) != want {
				t.Fatalf("accepted = %v, want %v", err == nil, want)
			}
		})
	}
}

// decodeRequest reads a GET query or a POST body, which the schema tells apart by mode.
func decodeRequest(input json.RawMessage) error {
	var fields map[string]any
	if err := json.Unmarshal(input, &fields); err != nil {
		return err
	}
	if fields["mode"] == "pq" {
		_, err := attestv2.DecodePQRequest(input)
		return err
	}
	query := url.Values{}
	for name, value := range fields {
		query.Set(name, fmt.Sprint(value))
	}
	_, err := attestv2.ParseLBQuery(query)
	return err
}

func TestDecodePQRequest(t *testing.T) {
	body := string(proofSchemaInput(t, "post-body-pq"))
	reordered := strings.Replace(body, `{"mode":"pq",`, "{", 1)
	reordered = strings.TrimSuffix(reordered, "}") + `, "mode": "pq"}`
	reordered = strings.Replace(reordered, `"want_router_key":false`, `"want_router_key":true`, 1)
	r, err := attestv2.DecodePQRequest([]byte(reordered))
	if err != nil || !r.WantRouterKey || !bytes.Contains([]byte(body), textOf(t, r.Nonce)) || !bytes.Contains([]byte(body), textOf(t, r.XWingEK)) {
		t.Fatalf("post-body-pq with reordered keys, spaces and want_router_key true: %+v, %v", r.WantRouterKey, err)
	}
	cases := map[string]string{
		"absent field":       strings.Replace(body, `,"want_router_key":false`, "", 1),
		"null field":         strings.Replace(body, `"want_router_key":false`, `"want_router_key":null`, 1),
		"case-variant field": strings.Replace(body, `"mode"`, `"Mode"`, 1),
		"mode lb":            strings.Replace(body, `"mode":"pq"`, `"mode":"lb"`, 1),
		"duplicate field":    strings.Replace(body, `{"mode":"pq",`, `{"mode":"lb","mode":"pq",`, 1),
		"trailing document":  body + "{}",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := attestv2.DecodePQRequest([]byte(raw)); err == nil {
				t.Fatal("pq request accepted")
			}
		})
	}
}

func TestDecodePQRequestErrorsQuoteNoInput(t *testing.T) {
	body := string(proofSchemaInput(t, "post-body-pq"))
	cases := map[string]string{
		"unknown key":       strings.Replace(body, `{`, `{"SECRETKEY":1,`, 1),
		"string for a bool": strings.Replace(body, `"want_router_key":false`, `"want_router_key":"SECRETVALUE"`, 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := attestv2.DecodePQRequest([]byte(raw))
			if err == nil || strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("DecodePQRequest = %v, want an error quoting no input", err)
			}
		})
	}
}

func TestParseLBQuery(t *testing.T) {
	var fields map[string]string
	if err := json.Unmarshal(proofSchemaInput(t, "get-query-lb"), &fields); err != nil {
		t.Fatal(err)
	}
	nonce := fields["nonce"]
	r, err := attestv2.ParseLBQuery(url.Values{"mode": {"lb"}, "nonce": {nonce}})
	if err != nil || string(textOf(t, r.Nonce)) != nonce {
		t.Fatalf("get-query-lb: nonce not kept, %v", err)
	}
	cases := map[string]url.Values{
		"two nonces":  {"mode": {"lb"}, "nonce": {nonce, nonce}},
		"mode pq":     {"mode": {"pq"}, "nonce": {nonce}},
		"two modes":   {"mode": {"lb", "lb"}, "nonce": {nonce}},
		"extra param": {"mode": {"lb"}, "nonce": {nonce}, "x": {""}},
	}
	for name, query := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := attestv2.ParseLBQuery(query); err == nil {
				t.Fatal("lb query accepted")
			}
		})
	}
}

func textOf(t *testing.T, v encoding.TextMarshaler) []byte {
	t.Helper()
	text, err := v.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func TestPQRequestSizeCap(t *testing.T) {
	requireSizeCap(t, attestv2.MaxPQRequestSize, func(raw []byte) error {
		_, err := attestv2.DecodePQRequest(raw)
		return err
	})
}

// requireSizeCap feeds non-JSON text, so only a cap checked before parsing returns ErrTooLarge.
func requireSizeCap(t *testing.T, maxSize int, decode func([]byte) error) {
	t.Helper()
	junk := bytes.Repeat([]byte("x"), maxSize)
	if err := decode(junk); err == nil || errors.Is(err, attestv2.ErrTooLarge) {
		t.Fatalf("junk of exactly the cap: %v, want a parse error", err)
	}
	if err := decode(append(junk, 'x')); !errors.Is(err, attestv2.ErrTooLarge) {
		t.Fatalf("junk one byte over the cap: %v, want ErrTooLarge", err)
	}
}

func TestFieldEncodingsRefuseNoncanonicalText(t *testing.T) {
	var blob attestv2.B64
	if err := blob.UnmarshalText([]byte("AAAA\nAAAA")); err == nil {
		t.Error("base64 with a line break accepted")
	}
	var digest attestv2.Digest
	if err := digest.UnmarshalText(bytes.Repeat([]byte("A"), 64)); err == nil {
		t.Error("uppercase hex digest accepted")
	}
	if err := digest.UnmarshalText([]byte(strings.Repeat("ab", 32))); err != nil {
		t.Fatalf("lowercase hex digest refused: %v", err)
	}
	decoded := digest
	if err := digest.UnmarshalText([]byte(strings.Repeat("00", 31) + "0g")); err == nil || digest != decoded {
		t.Error("non-hex digest accepted or partly written")
	}
}
