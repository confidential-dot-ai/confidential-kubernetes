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

// Bump: copy the file from attestation-spec test-vectors/ and update its digest.
const transcriptsSHA256 = "9adc6b09a5b82609a1fad53b5d1838eb053f14d571efb258f245c0f7ae50f67a"

// refusedByDecoding lists cases whose binding fails the bundle schema.
var refusedByDecoding = map[string]bool{"lb-forbidden-webpki": true}

type bindingClaimsCase struct {
	Step                 string `json:"step"`
	Mode                 string `json:"mode"`
	RequestMode          string `json:"request_mode"`
	Nonce                string `json:"nonce"`
	RequestNonce         string `json:"request_nonce"`
	FrontDoorMode        string `json:"front_door_mode"`
	AnchorFrontDoorMode  string `json:"anchor_front_door_mode"`
	ServingLeafSHA256    string `json:"serving_leaf_sha256"`
	ObservedLeafSHA256   string `json:"observed_leaf_sha256"`
	XWingEKSHA256        string `json:"xwing_ek_sha256"`
	RequestXWingEKSHA256 string `json:"request_xwing_ek_sha256"`
	WantRouterKey        bool   `json:"want_router_key"`
	RouterKeyPresent     bool   `json:"router_key_present"`
}

func TestBindingClaimsVectors(t *testing.T) {
	ran := 0
	for _, v := range loadVectors(t, "transcripts.json", transcriptsSHA256) {
		var step struct {
			Step string `json:"step"`
		}
		if err := json.Unmarshal(v.Input, &step); err != nil || step.Step != "binding_claims" {
			continue
		}
		ran++
		t.Run(v.Name, func(t *testing.T) {
			c := strictBindingClaims(t, v.Input)
			bundle, err := attestv2.DecodeBundle(bundleWithClaims(t, c))
			if (err != nil) != refusedByDecoding[v.Name] {
				t.Fatalf("decoding refused = %v, want %v", err != nil, refusedByDecoding[v.Name])
			}
			if err != nil {
				return
			}
			err = attestv2.MatchRequest(requestFor(t, c, bundle), expectedFor(t, c), bundle)
			if want := expectedBool(t, v); (err == nil) != want || (err != nil && !errors.Is(err, attestv2.ErrTranscriptMismatch)) {
				t.Fatalf("match accepted = %v, want %v, or refusal is not a transcript mismatch", err == nil, want)
			}
		})
	}
	if ran != 11 {
		t.Fatalf("ran %d binding_claims cases, want 11", ran)
	}
}

func TestMatchRequestRefuses(t *testing.T) {
	pqBundle := decodeShape(t, pqShape)
	lbBundle := decodeShape(t, lbTDX)
	pq := pqBundle.Binding.Claims.(attestv2.PQBinding)
	request := attestv2.PQRequest{Mode: "pq", Nonce: pqBundle.Nonce, XWingEK: pq.XWingEK}
	anchor := attestv2.Expected{FrontDoorMode: pq.FrontDoorMode}
	if err := attestv2.MatchRequest(request, anchor, pqBundle); err != nil {
		t.Fatalf("matching pq request refused: %v", err)
	}
	// A zero Expected leaves only the mode check to refuse the first two.
	for name, tt := range map[string]struct {
		req    attestv2.Request
		want   attestv2.Expected
		bundle attestv2.Bundle
	}{
		"lb request, pq bundle": {attestv2.LBRequest{Nonce: pqBundle.Nonce}, attestv2.Expected{}, pqBundle},
		"pq request, lb bundle": {attestv2.PQRequest{Mode: "pq", Nonce: lbBundle.Nonce}, attestv2.Expected{}, lbBundle},
		"other front-door mode": {request, attestv2.Expected{FrontDoorMode: "ta"}, pqBundle},
	} {
		t.Run(name, func(t *testing.T) {
			if err := attestv2.MatchRequest(tt.req, tt.want, tt.bundle); !errors.Is(err, attestv2.ErrTranscriptMismatch) {
				t.Fatalf("MatchRequest = %v, want ErrTranscriptMismatch", err)
			}
		})
	}
}

func decodeShape(t *testing.T, shape string) attestv2.Bundle {
	t.Helper()
	b, err := attestv2.DecodeBundle(proofSchemaInput(t, shape))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// strictBindingClaims fails on an unknown input key, so a vector bump that adds a claim is noticed.
func strictBindingClaims(t *testing.T, input json.RawMessage) bindingClaimsCase {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.DisallowUnknownFields()
	var c bindingClaimsCase
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

func bundleWithClaims(t *testing.T, c bindingClaimsCase) []byte {
	t.Helper()
	shape := map[bool]string{false: pqShape, true: pqRouter}[c.RouterKeyPresent]
	if c.Mode == "lb" {
		shape = lbTDX
	}
	doc := shapeDoc(t, shape)
	doc["nonce"] = c.Nonce
	binding := doc["binding"].(map[string]any)
	binding["front_door_mode"] = c.FrontDoorMode
	if c.Mode == "lb" {
		binding["serving_leaf_sha256"] = c.ServingLeafSHA256
	}
	return marshal(t, doc)
}

// requestFor builds the case's request; a differing key digest flips one bit of the bundle key.
func requestFor(t *testing.T, c bindingClaimsCase, b attestv2.Bundle) attestv2.Request {
	t.Helper()
	if c.RequestMode == "lb" {
		r, err := attestv2.ParseLBQuery(url.Values{"mode": {"lb"}, "nonce": {c.RequestNonce}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := attestv2.PQRequest{Mode: "pq", WantRouterKey: c.WantRouterKey}
	if err := r.Nonce.UnmarshalText([]byte(c.RequestNonce)); err != nil {
		t.Fatal(err)
	}
	if pq, ok := b.Binding.Claims.(attestv2.PQBinding); ok {
		r.XWingEK = pq.XWingEK
	}
	if c.RequestXWingEKSHA256 != c.XWingEKSHA256 {
		r.XWingEK[0] ^= 1
	}
	return r
}

func expectedFor(t *testing.T, c bindingClaimsCase) attestv2.Expected {
	t.Helper()
	want := attestv2.Expected{FrontDoorMode: c.AnchorFrontDoorMode}
	if c.ObservedLeafSHA256 != "" {
		if err := want.ServingLeafSHA256.UnmarshalText([]byte(c.ObservedLeafSHA256)); err != nil {
			t.Fatal(err)
		}
	}
	return want
}
