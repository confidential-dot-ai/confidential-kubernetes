package cdschain

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// Bump: re-copy every testdata/ file from test-vectors/ of github.com/confidential-dot-ai/attestation-spec at a new commit, then update the constants.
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

func p256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// signedEnvelope signs body without SignEnvelope's body checks.
func signedEnvelope(t *testing.T, side Side, key *ecdsa.PrivateKey, body []byte) Envelope {
	t.Helper()
	sigB64, err := operatorauth.SignDetached(key, signedMessage(side, body))
	if err != nil {
		t.Fatal(err)
	}
	return Envelope{
		body:   body,
		sigB64: sigB64,
	}
}

// signedStoredEntry signs body, encodes the entry and parses it back.
func signedStoredEntry(t *testing.T, side Side, key *ecdsa.PrivateKey, body []byte) Envelope {
	t.Helper()
	signed, err := SignEnvelope(side, key, body)
	if err != nil {
		t.Fatal(err)
	}
	return reparsed(t, signed)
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

func TestChainVectorsSignAndVerify(t *testing.T) {
	for _, tc := range readChainVectors(t) {
		t.Run(tc.Name, func(t *testing.T) {
			side := vectorSide(t, tc)
			body := decodeB64(t, tc.Input.BodyB64)
			if !bytes.Equal(signedMessage(side, body), decodeB64(t, tc.Expected.SignaturePreimageB64)) {
				t.Fatal("signature preimage differs from the vector")
			}
			key := p256Key(t)
			entry := signedStoredEntry(t, side, key, body)
			got, err := entry.VerifySignature(side, []*ecdsa.PublicKey{&p256Key(t).PublicKey, &key.PublicKey})
			if err != nil || !bytes.Equal(got.raw, body) {
				t.Fatalf("VerifySignature = %v, want the signed body", err)
			}
			if got.Side() != side {
				t.Fatalf("SignedBody is not of the %s chain", tc.Input.Chain)
			}
		})
	}
}

func TestVerifySignatureRefuses(t *testing.T) {
	body := []byte(`{"prev":"` + entryZeroPrev + `","seq":0,"v":2}`)
	key := p256Key(t)
	signed, err := SignEnvelope(Public, key, body)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seqChanged := Envelope{
		body:   bytes.Replace(body, []byte(`"seq":0`), []byte(`"seq":1`), 1),
		sigB64: signed.sigB64,
	}
	cases := map[string]struct {
		entry Envelope
		side  Side
		keys  []*ecdsa.PublicKey
	}{
		"seq changed after signing":         {entry: seqChanged, side: Public, keys: []*ecdsa.PublicKey{&key.PublicKey}},
		"signed for the other side":         {entry: signed, side: Private, keys: []*ecdsa.PublicKey{&key.PublicKey}},
		"a P-384 key among the signer keys": {entry: signed, side: Public, keys: []*ecdsa.PublicKey{&key.PublicKey, &p384.PublicKey}},
		"a nil key among the signer keys":   {entry: signed, side: Public, keys: []*ecdsa.PublicKey{&key.PublicKey, nil}},
		"no signer keys":                    {entry: signed, side: Public, keys: []*ecdsa.PublicKey{}},
		"nil signer keys":                   {entry: signed, side: Public, keys: nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := tc.entry.VerifySignature(tc.side, tc.keys); err == nil {
				t.Fatal("VerifySignature accepted the entry")
			}
		})
	}
}

func TestSignEnvelopeRefusesP384Key(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignEnvelope(Public, p384, []byte(`{"prev":"`+entryZeroPrev+`","seq":0,"v":2}`)); err == nil {
		t.Fatal("SignEnvelope accepted a P-384 key")
	}
}

func TestSignEnvelopeKeepsItsOwnBody(t *testing.T) {
	body := []byte(`{"prev":"` + entryZeroPrev + `","seq":0,"v":2}`)
	key := p256Key(t)
	entry, err := SignEnvelope(Public, key, body)
	if err != nil {
		t.Fatal(err)
	}
	body[len(body)-2] = '3'
	if _, err := entry.VerifySignature(Public, []*ecdsa.PublicKey{&key.PublicKey}); err != nil {
		t.Fatalf("VerifySignature after the caller changed its buffer = %v", err)
	}
}

func TestBodyNotParsedBeforeSignatureVerifies(t *testing.T) {
	entry := signedEnvelope(t, Public, p256Key(t), []byte("not JSON"))
	_, err := entry.VerifySignature(Public, []*ecdsa.PublicKey{&p256Key(t).PublicKey})
	if !errors.Is(err, errEnvelopeSignature) {
		t.Fatalf("VerifySignature = %v, want the signature error", err)
	}
}

func TestSignedBodyRefused(t *testing.T) {
	const planted = "planted-input"
	nonZero := strings.Repeat("1", 64)
	cases := map[string]string{
		"not JSON":                              `not JSON`,
		"not canonical":                         `{"seq":0,"prev":"` + entryZeroPrev + `","v":2}`,
		"format version 1":                      `{"prev":"` + entryZeroPrev + `","seq":0,"v":1}`,
		"format version 3":                      `{"prev":"` + entryZeroPrev + `","seq":0,"v":3}`,
		"version missing":                       `{"prev":"` + entryZeroPrev + `","seq":0}`,
		"version as text":                       `{"prev":"` + entryZeroPrev + `","seq":0,"v":"` + planted + `"}`,
		"entry 0 with a nonzero prev":           `{"prev":"` + nonZero + `","seq":0,"v":2}`,
		"entry 0 without prev":                  `{"seq":0,"v":2}`,
		"entry 0 as entry 1 if ſeq matched seq": `{"prev":"` + nonZero + `","seq":0,"v":2,"ſeq":1}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			key := p256Key(t)
			entry := signedEnvelope(t, Private, key, []byte(body))
			_, err := entry.VerifySignature(Private, []*ecdsa.PublicKey{&key.PublicKey})
			if err == nil || errors.Is(err, errEnvelopeSignature) || strings.Contains(err.Error(), planted) {
				t.Fatalf("VerifySignature = %v, want a body error that does not quote the body", err)
			}
			if _, err := SignEnvelope(Private, key, []byte(body)); err == nil {
				t.Fatal("SignEnvelope accepted the body")
			}
		})
	}
}

func TestEnvelopeJSONIsTheStoredForm(t *testing.T) {
	entry := signedStoredEntry(t, Private, p256Key(t), mustCanonical(t, publicEntryBody(0, Hash{}.String(), "nodes", object{})))
	stored, err := entry.Encode()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jcs.Marshal(map[string][]Envelope{"entries": {entry}})
	if err != nil {
		t.Fatal(err)
	}
	if string(doc) != `{"entries":[`+string(stored)+`]}` {
		t.Fatal("envelope list does not marshal as stored forms")
	}
	var decoded map[string][]Envelope
	if err := jcs.UnmarshalExact(doc, len(doc), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["entries"][0].Hash(Private) != entry.Hash(Private) || decoded["entries"][0].sigB64 != entry.sigB64 {
		t.Fatal("envelope list does not unmarshal to the entry")
	}
	if _, err := json.Marshal(Envelope{}); err == nil {
		t.Fatal("json.Marshal accepted an envelope with no body")
	}
}

func TestEnvelopeJSONRefuses(t *testing.T) {
	entry := signedStoredEntry(t, Public, p256Key(t), mustCanonical(t, publicEntryBody(0, Hash{}.String(), "nodes", object{})))
	for name, doc := range map[string]string{
		"null":                    `null`,
		"non-canonical key order": `{"sig_b64":"` + entry.sigB64 + `","body_b64":"` + base64.StdEncoding.EncodeToString(entry.body) + `"}`,
		"unknown field":           `{"body_b64":"e30=","` + inputCanary + `":1,"sig_b64":"` + entry.sigB64 + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var decoded Envelope
			err := json.Unmarshal([]byte(doc), &decoded)
			if err == nil || strings.Contains(err.Error(), inputCanary) {
				t.Fatalf("json.Unmarshal error = %v, want a refusal that does not quote input", err)
			}
		})
	}
}
