package cdschain

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

// Bump: re-copy both files from test-vectors/ of github.com/confidential-dot-ai/attestation-spec at a new commit, then update the constants.
const (
	specCommit                = "0c56475593261e5c5c97decb8aa2ac47d0c2f415"
	chainVectorsSHA256        = "b22095bfbce2792e0e3e7ac79fa8800477dab0f058a8a71f6daba86d89161801"
	chainSchemaVectorsSHA256  = "82a3f4c253c2d042ad9fc0fc6b2662b559c5a5a05ed4e4aceb6ac40118d75229"
	chainVectorCount          = 2
	envelopeSchemaVectorCount = 3
)

var sideNamed = map[string]Side{
	"public":  Public,
	"private": Private,
}

type chainVector struct {
	Name  string `json:"name"`
	Input struct {
		BodyB64 string `json:"body_b64"`
		Chain   string `json:"chain"`
	} `json:"input"`
	Expected struct {
		EntryHash            string `json:"entry_hash"`
		EntryPreimageB64     string `json:"entry_preimage_b64"`
		SignaturePreimageB64 string `json:"signature_preimage_b64"`
	} `json:"expected"`
}

type schemaVector struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected bool            `json:"expected"`
}

func readSpecVectors[T any](t *testing.T, file, wantSHA256 string) []T {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != wantSHA256 {
		t.Fatalf("testdata/%s is not the copy from spec commit %s", file, specCommit)
	}
	var vectors struct {
		Cases []T `json:"cases"`
	}
	if err := strictjson.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("decode testdata/%s: %v", file, err)
	}
	return vectors.Cases
}

func readChainVectors(t *testing.T) []chainVector {
	t.Helper()
	cases := readSpecVectors[chainVector](t, "chain.json", chainVectorsSHA256)
	if len(cases) != chainVectorCount {
		t.Fatalf("got %d chain vectors, want %d", len(cases), chainVectorCount)
	}
	return cases
}

// readEnvelopeSchemaVectors returns the chains-schemas.json cases for envelope.schema.json only.
func readEnvelopeSchemaVectors(t *testing.T) []schemaVector {
	t.Helper()
	var envelopeCases []schemaVector
	for _, tc := range readSpecVectors[schemaVector](t, "chains-schemas.json", chainSchemaVectorsSHA256) {
		if tc.Schema == "envelope.schema.json" {
			envelopeCases = append(envelopeCases, tc)
		}
	}
	if len(envelopeCases) != envelopeSchemaVectorCount {
		t.Fatalf("got %d envelope vectors, want %d", len(envelopeCases), envelopeSchemaVectorCount)
	}
	return envelopeCases
}

func vectorSide(t *testing.T, tc chainVector) Side {
	t.Helper()
	side, ok := sideNamed[tc.Input.Chain]
	if !ok {
		t.Fatalf("unknown chain %q", tc.Input.Chain)
	}
	return side
}

func decodeB64(t *testing.T, text string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// reparsed encodes entry, parses it back and checks that the parsed entry encodes to the same bytes.
func reparsed(t *testing.T, entry Envelope) Envelope {
	t.Helper()
	stored, err := entry.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEnvelope(stored)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := parsed.Encode(); err != nil || !bytes.Equal(again, stored) {
		t.Fatalf("parsed entry encodes differently: %v", err)
	}
	return parsed
}

// entryOfSize is an entry with body {} whose stored form has exactly size bytes.
func entryOfSize(size int) Envelope {
	overhead := len(`{"body_b64":"e30=","sig_b64":""}`)
	return Envelope{
		body:   []byte("{}"),
		sigB64: strings.Repeat("A", size-overhead),
	}
}

func TestChainVectorsEntryHash(t *testing.T) {
	for _, tc := range readChainVectors(t) {
		t.Run(tc.Name, func(t *testing.T) {
			side := vectorSide(t, tc)
			body := decodeB64(t, tc.Input.BodyB64)
			if !bytes.Equal(entryPreimage(side, body), decodeB64(t, tc.Expected.EntryPreimageB64)) {
				t.Fatal("entry preimage differs from the vector")
			}
			if reparsed(t, Envelope{body: body, sigB64: "c2ln"}).Hash(side).String() != tc.Expected.EntryHash {
				t.Fatal("entry hash differs from the vector")
			}
		})
	}
}

func TestEnvelopeSchemaVectors(t *testing.T) {
	for _, tc := range readEnvelopeSchemaVectors(t) {
		t.Run(tc.Name, func(t *testing.T) {
			raw, err := jcs.Canonicalize(tc.Input)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseEnvelope(raw); (err == nil) != tc.Expected {
				t.Fatalf("ParseEnvelope accepted = %t, want %t", err == nil, tc.Expected)
			}
		})
	}
}

func TestHashIsOverExactBodyBytes(t *testing.T) {
	nonCanonicalBody := []byte("{ \"v\" : 2 }")
	want := sha256.Sum256(append([]byte("c8s-public-chain-entry/v2\x00"), nonCanonicalBody...))
	if got := reparsed(t, Envelope{body: nonCanonicalBody, sigB64: "c2ln"}).Hash(Public); got != Hash(want) {
		t.Fatal("entry hash is not over the exact body bytes")
	}
}

func TestParseEnvelopeRefuses(t *testing.T) {
	sig := base64.StdEncoding.EncodeToString([]byte("sig"))
	cases := map[string]string{
		"members out of order":                `{"sig_b64":"` + sig + `","body_b64":"e30="}`,
		"whitespace":                          `{"body_b64": "e30=","sig_b64":"` + sig + `"}`,
		"trailing newline":                    `{"body_b64":"e30=","sig_b64":"` + sig + `"}` + "\n",
		"name folded from a long s":           `{"body_b64":"e30=","ſig_b64":"` + sig + `"}`,
		"sig missing":                         `{"body_b64":"e30="}`,
		"unknown member":                      `{"body_b64":"e30=","extra":1,"sig_b64":"` + sig + `"}`,
		"empty body":                          `{"body_b64":"","sig_b64":"` + sig + `"}`,
		"nonzero padding bits in body":        `{"body_b64":"e31=","sig_b64":"` + sig + `"}`,
		"JSON-escaped newline in body base64": `{"body_b64":"e3\n0=","sig_b64":"` + sig + `"}`,
		"body null":                           `{"body_b64":null,"sig_b64":"` + sig + `"}`,
		"empty sig":                           `{"body_b64":"e30=","sig_b64":""}`,
		"unpadded sig":                        `{"body_b64":"e30=","sig_b64":"c2lnMQ"}`,
		"JSON-escaped newline in sig base64":  `{"body_b64":"e30=","sig_b64":"c2ln\nMQ=="}`,
		"URL alphabet in sig":                 `{"body_b64":"e30=","sig_b64":"-_-_"}`,
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseEnvelope([]byte(data)); err == nil {
				t.Fatal("ParseEnvelope accepted the envelope")
			}
		})
	}
}

func TestParseEnvelopeErrorsQuoteNoInput(t *testing.T) {
	const planted = "planted-input"
	for _, data := range []string{
		`{"body_b64":"e30=","planted-input":1,"sig_b64":"c2ln"}`,
		`{"body_b64":"planted-input","sig_b64":"c2ln"}`,
		`{"body_b64":"e30=","sig_b64":"planted-input"}`,
	} {
		_, err := ParseEnvelope([]byte(data))
		if err == nil || strings.Contains(err.Error(), planted) {
			t.Fatalf("ParseEnvelope = %v, want an error that does not quote the input", err)
		}
	}
}

func TestParseEnvelopeSizeCap(t *testing.T) {
	atCap, err := entryOfSize(MaxEntryBytes).Encode()
	if err != nil || len(atCap) != MaxEntryBytes {
		t.Fatalf("Encode = %d bytes, %v; want %d bytes", len(atCap), err, MaxEntryBytes)
	}
	if _, err := ParseEnvelope(atCap); err != nil {
		t.Fatalf("ParseEnvelope refused an entry of MaxEntryBytes: %v", err)
	}
	if _, err := ParseEnvelope(bytes.Repeat([]byte("["), MaxEntryBytes)); err == nil || errors.Is(err, jcs.ErrTooLarge) {
		t.Fatalf("ParseEnvelope of MaxEntryBytes of non-JSON = %v, want a parse error", err)
	}
	if _, err := ParseEnvelope(bytes.Repeat([]byte("["), MaxEntryBytes+1)); !errors.Is(err, jcs.ErrTooLarge) {
		t.Fatalf("ParseEnvelope of one byte over = %v, want the size error before parsing", err)
	}
}

func TestEncodeRefuses(t *testing.T) {
	if _, err := entryOfSize(MaxEntryBytes + 1).Encode(); !errors.Is(err, jcs.ErrTooLarge) {
		t.Fatalf("Encode of one byte over = %v, want the size error", err)
	}
	if _, err := (Envelope{}).Encode(); err == nil {
		t.Fatal("Encode wrote an entry without a body or signature")
	}
}
