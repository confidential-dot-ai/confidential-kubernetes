package trustanchor

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/launchfiles"
)

// Bump: re-copy both files from test-vectors/ of github.com/confidential-dot-ai/attestation-spec
// (now 0c56475593261e5c5c97decb8aa2ac47d0c2f415), then update these sha256sums and the
// case counts asserted below.
const (
	bootSchemasSHA256   = "3650f7021012c2e2245e2a232dd888971546b301b1f8cd03d96748cb59410259"
	canonicalJSONSHA256 = "1424002114ecb5959695befbe1748391deb8c32756ec59fa65cff395037d1a2f"
)

// specPlaceholderKey is the vectors' stand-in key text, which is not SPKI.
const specPlaceholderKey = "-----BEGIN PUBLIC KEY-----\nAQID\n-----END PUBLIC KEY-----"

const (
	p256PEM      = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEi6664yS5d2c9uFriSdm/EpW41BSb\nWSOxiSs5+I/+skbkFzQ41XnF/SG4Sgzzoy+/V4/1CzSGTTPvhZS69CIycA==\n-----END PUBLIC KEY-----\n"
	otherP256PEM = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvSOVDNJM9oJg5eZCt4BGh15XMCIZ\nkAJ+A07VLMfiHWZ+dyNamfM01UFaSqZq+kAf6wpG3LCIGZ1ffZXG0XBwLA==\n-----END PUBLIC KEY-----\n"
	p384PEM      = "-----BEGIN PUBLIC KEY-----\nMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEMkJSJNgiXHFj/LRecalZGA6GrxImBEJl\nLHAZMtSD8SlLGX5gbkRd0s5sbxTtSSLcjREiYGxrGVmy6Qz2umt3RtowADrN+8GI\n6ZMEm/whMkO1ahoomjG8Yh/PVfDmoiOa\n-----END PUBLIC KEY-----\n"
	ed25519PEM   = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAJ0GG3vK+Ls7Ppm1r9BxaQtny69xSfia+SxSbBXmVs5A=\n-----END PUBLIC KEY-----\n"
)

// p256PEM's key in three DER encodings that x509.ParsePKIXPublicKey accepts but are
// not the key's one SPKI DER: a NULL after the BIT STRING, a NULL in the
// AlgorithmIdentifier, and a BIT STRING of the point shifted by 3 unused bits.
const (
	nullAfterPointPEM  = "-----BEGIN PUBLIC KEY-----\nMFswEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEi6664yS5d2c9uFriSdm/EpW41BSb\nWSOxiSs5+I/+skbkFzQ41XnF/SG4Sgzzoy+/V4/1CzSGTTPvhZS69CIycAUA\n-----END PUBLIC KEY-----\n"
	nullInAlgorithmPEM = "-----BEGIN PUBLIC KEY-----\nMFswFQYHKoZIzj0CAQYIKoZIzj0DAQcFAANCAASLrrrjJLl3Zz24WuJJ2b8SlbjU\nFJtZI7GJKzn4j/6yRuQXNDjVecX9IbhKDPOjL79Xj/ULNIZNM++FlLr0IjJw\n-----END PUBLIC KEY-----\n"
	unusedBitsPEM      = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgMkXXXXGSXLuzntwtcSTs34lK3GoKTa\nyR2MSVnPxH/1kjcguaHGq84v6Q3CUGedGX36vH+oWaQyaZ98LKXXoRGTgA==\n-----END PUBLIC KEY-----\n"
)

type schemaCase struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected bool            `json:"expected"`
}

type canonicalCase struct {
	Name  string `json:"name"`
	Input struct {
		Raw string `json:"raw"`
	} `json:"input"`
	Expected struct {
		Canonical bool `json:"canonical"`
	} `json:"expected"`
}

func readVectors[C any](t *testing.T, file, wantSHA256 string) []C {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(data); hex.EncodeToString(digest[:]) != wantSHA256 {
		t.Fatalf("testdata/%s does not match its pinned SHA-256", file)
	}
	var vectors struct {
		Cases []C `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("decode testdata/%s: %v", file, err)
	}
	return vectors.Cases
}

// anchorVectors maps trust-anchor case names to JCS inputs with a real operator key.
func anchorVectors(t *testing.T) map[string]schemaCase {
	t.Helper()
	anchors := map[string]schemaCase{}
	for _, tc := range readVectors[schemaCase](t, "boot-schemas.json", bootSchemasSHA256) {
		if tc.Schema == "trust-anchor.schema.json" {
			raw, err := jcs.Canonicalize(tc.Input)
			if err != nil {
				t.Fatal(err)
			}
			tc.Input = withP256OperatorKey(t, raw)
			anchors[tc.Name] = tc
		}
	}
	if len(anchors) != 20 {
		t.Fatalf("found %d trust-anchor cases, want 20", len(anchors))
	}
	return anchors
}

// withP256OperatorKey swaps specPlaceholderKey for p256PEM; any other key must parse.
func withP256OperatorKey(t *testing.T, raw []byte) []byte {
	t.Helper()
	var doc struct {
		OperatorKeys []string `json:"operator_keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, text := range doc.OperatorKeys {
		if _, err := runtimemeasure.ParsePublicKeyPEM([]byte(text)); err != nil && text != specPlaceholderKey {
			t.Fatalf("vector key is neither the placeholder nor a public key: %v", err)
		}
	}
	return bytes.ReplaceAll(raw, mustJCS(t, specPlaceholderKey), mustJCS(t, p256PEM))
}

func TestSpecSchemaVectors(t *testing.T) {
	for name, tc := range anchorVectors(t) {
		t.Run(name, func(t *testing.T) {
			requireAcceptedByRole(t, tc.Input, tc.Expected)
		})
	}
}

func TestSpecCanonicalVectors(t *testing.T) {
	ran := 0
	for _, tc := range readVectors[canonicalCase](t, "canonical.json", canonicalJSONSHA256) {
		if !strings.HasPrefix(tc.Name, "anchor-") {
			continue
		}
		ran++
		t.Run(tc.Name, func(t *testing.T) {
			raw := withP256OperatorKey(t, []byte(tc.Input.Raw))
			requireAcceptedByRole(t, raw, tc.Expected.Canonical)
			for _, err := range parseErrors(raw) {
				if !tc.Expected.Canonical && !errors.Is(err, jcs.ErrNotCanonical) {
					t.Fatalf("parse error = %v, want jcs.ErrNotCanonical", err)
				}
			}
		})
	}
	if ran != 4 {
		t.Fatalf("ran %d anchor-* canonical cases, want 4", ran)
	}
}

// parseErrors returns the error of each role's parser for raw.
func parseErrors(raw []byte) []error {
	_, taErr := ParseTA(raw)
	_, workerErr := ParseWorker(raw)
	return []error{taErr, workerErr}
}

// requireAcceptedByRole requires the parser of raw's role to accept it exactly when
// accept is set, and every other parser to refuse it.
func requireAcceptedByRole(t *testing.T, raw []byte, accept bool) {
	t.Helper()
	var doc struct {
		Role string `json:"role"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	wantTA, wantWorker := accept && doc.Role == launchfiles.TA, accept && doc.Role == launchfiles.Worker
	_, taErr := ParseTA(raw)
	_, workerErr := ParseWorker(raw)
	if (taErr == nil) != wantTA || (workerErr == nil) != wantWorker {
		t.Fatalf("role %q, want accepted %t: ParseTA = %v, ParseWorker = %v", doc.Role, accept, taErr, workerErr)
	}
}

func TestParsedTA(t *testing.T) {
	twoKeys := set("operator_keys", []string{p256PEM, otherP256PEM})
	got, err := ParseTA(edited(t, anchorVectors(t)["trust-anchor-ta-kms"].Input, twoKeys))
	if err != nil {
		t.Fatal(err)
	}
	requireKeys(t, got.OperatorKeys, p256PEM, otherP256PEM)
	got.OperatorKeys = nil
	want := TA{
		ClusterID:        "demo",
		OperatorIdentity: "https://operator.example/identity",
		ReplicaSlots:     5,
		KMSTLSSPKISHA256: "sha256:3c47ef972d531d524daa15fa33dd885dd23de6221bbd10a29eb42ecfcf2ef422",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("ParseTA (-want +got):\n%s", diff)
	}
}

// requireKeys requires keys to be the keys of pems, in order.
func requireKeys(t *testing.T, keys []*ecdsa.PublicKey, pems ...string) {
	t.Helper()
	if len(keys) != len(pems) {
		t.Fatalf("got %d operator keys, want %d", len(keys), len(pems))
	}
	for i, text := range pems {
		want, err := runtimemeasure.ParsePublicKeyPEM([]byte(text))
		if err != nil || !keys[i].Equal(want) {
			t.Fatalf("operator key %d does not match its text (%v)", i, err)
		}
	}
}

// TestNonCanonicalKeyDER refuses keys that attestation-go's parser reads as p256PEM's
// key but whose DER is not that key's one SPKI encoding.
func TestNonCanonicalKeyDER(t *testing.T) {
	anchor := anchorVectors(t)[taVector].Input
	for name, text := range map[string]string{
		"NULL after the point":     nullAfterPointPEM,
		"NULL in the algorithm":    nullInAlgorithmPEM,
		"3 unused BIT STRING bits": unusedBitsPEM,
	} {
		t.Run(name, func(t *testing.T) {
			key, err := runtimemeasure.ParsePublicKeyPEM([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			requireKeys(t, []*ecdsa.PublicKey{key}, p256PEM)
			requireAcceptedByRole(t, edited(t, anchor, set("operator_keys", []string{text})), false)
		})
	}
}

func TestParsedWorker(t *testing.T) {
	anchors := anchorVectors(t)
	got, err := ParseWorker(edited(t, anchors["trust-anchor-gpu-required"].Input, func(doc map[string]any) {
		setIn("worker", "pool", "gpus")(doc)
		setIn("worker", "front_door_mode", "acme")(doc)
	}))
	if err != nil {
		t.Fatal(err)
	}
	requireKeys(t, got.OperatorKeys, p256PEM)
	got.OperatorKeys = nil
	genesis, err := hex.DecodeString("aeebad4a796fcc2e15dc4c6061b45ed9b373f26adfc798ca7d2d8cc58182718e")
	if err != nil {
		t.Fatal(err)
	}
	want := Worker{
		ClusterID:        "demo",
		OperatorIdentity: "https://operator.example/identity",
		Pool:             "gpus",
		TAGenesis:        [32]byte(genesis),
		FrontDoorMode:    FrontDoorACME,
		NVIDIAGPUModels:  &[]string{"GB200-SXM-192GB"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("ParseWorker (-want +got):\n%s", diff)
	}
}

func TestGPUModelStates(t *testing.T) {
	anchors := anchorVectors(t)
	unspecified, unspecifiedErr := ParseWorker(anchors["trust-anchor-gpu-unspecified"].Input)
	forbidden, forbiddenErr := ParseWorker(anchors["trust-anchor-gpu-forbidden"].Input)
	if err := errors.Join(unspecifiedErr, forbiddenErr); err != nil {
		t.Fatal(err)
	}
	if unspecified.NVIDIAGPUModels != nil || forbidden.NVIDIAGPUModels == nil || len(*forbidden.NVIDIAGPUModels) != 0 {
		t.Fatal("nvidia_gpu_models does not keep absent and empty apart")
	}
}

func TestFrontDoorModeValues(t *testing.T) {
	got := []FrontDoorMode{FrontDoorTA, FrontDoorACME, FrontDoorWebPKI, FrontDoorNone}
	if diff := cmp.Diff([]FrontDoorMode{"ta", "acme", "webpki", "none"}, got); diff != "" {
		t.Fatalf("FrontDoorMode values (-want +got):\n%s", diff)
	}
}

// TestRefusedOperatorIdentities covers URLs that the spec's https type refuses.
func TestRefusedOperatorIdentities(t *testing.T) {
	anchors := anchorVectors(t)
	for name, text := range map[string]string{
		"a space":                           "https://example.com/a b",
		"a backslash":                       "https://example.com/a\\b",
		"a control character":               "https://example.com/a\x01b",
		"a DEL character":                   "https://example.com/a\x7fb",
		"non-ASCII text":                    "https://example.com/\u00e9",
		"a bad escape in the path":          "https://example.com/%zz",
		"a bad escape in the fragment":      "https://example.com/?q#%zz",
		"a bracketed host that is not IPv6": "https://[:::]/",
		"a bracketed IPv4 address":          "https://[1.2.3.4]/",
	} {
		t.Run(name, func(t *testing.T) {
			for _, vector := range []string{taVector, workerVector} {
				requireAcceptedByRole(t, edited(t, anchors[vector].Input, set("operator_identity", text)), false)
			}
		})
	}
}

func TestEditedAnchors(t *testing.T) {
	anchors := anchorVectors(t)
	for name, tc := range editCases {
		t.Run(name, func(t *testing.T) {
			requireAcceptedByRole(t, edited(t, anchors[tc.vector].Input, tc.edit), tc.accept)
		})
	}
}

type editCase struct {
	vector string
	edit   func(doc map[string]any)
	accept bool
}

const taVector, workerVector = "trust-anchor-ta", "trust-anchor-gpu-unspecified"

var editCases = map[string]editCase{
	"three replica slots":                     {taVector, setIn("ta", "replica_slots", 3), true},
	"schema v2":                               {taVector, set("schema", "c8s-trust-anchor/v2"), false},
	"untagged kms_tls_spki_sha256":            {taVector, setIn("ta", "kms_tls_spki_sha256", strings.Repeat("a", 64)), false},
	"uppercase kms_tls_spki_sha256":           {taVector, setIn("ta", "kms_tls_spki_sha256", "sha256:"+strings.Repeat("A", 64)), false},
	"empty cluster_id":                        {taVector, set("cluster_id", ""), false},
	"operator_identity with a no-break space": {taVector, set("operator_identity", "https://example.com/a\u00a0b"), false},
	"operator_identity without a host":        {taVector, set("operator_identity", "https://"), false},
	"operator_identity with uppercase HTTPS":  {taVector, set("operator_identity", "HTTPS://example.com"), false},
	"P-384 key":                               {taVector, set("operator_keys", []string{p384PEM}), false},
	"Ed25519 key":                             {taVector, set("operator_keys", []string{ed25519PEM}), false},
	"one key in CRLF text":                    {taVector, set("operator_keys", []string{strings.ReplaceAll(p256PEM, "\n", "\r\n")}), true},
	"one key twice, in LF and in CRLF text":   {taVector, set("operator_keys", []string{p256PEM, strings.ReplaceAll(p256PEM, "\n", "\r\n")}), false},
	"text before the PEM block":               {taVector, set("operator_keys", []string{"x\n" + p256PEM}), false},
	"PEM header":                              {taVector, set("operator_keys", []string{strings.Replace(p256PEM, "-----\n", "-----\nComment: x\n\n", 1)}), false},
	"worker anchor with a ta section too":     {workerVector, set("ta", map[string]any{"replica_slots": 1}), false},
	"worker section with role ta":             {workerVector, set("role", launchfiles.TA), false},
	"acme front door":                         {workerVector, setIn("worker", "front_door_mode", "acme"), true},
	"webpki front door":                       {workerVector, setIn("worker", "front_door_mode", "webpki"), true},
	"uppercase ta_genesis":                    {workerVector, setIn("worker", "ta_genesis", strings.Repeat("A", 64)), false},
	"ta_genesis of 66 characters":             {workerVector, setIn("worker", "ta_genesis", strings.Repeat("a", 66)), false},
	"empty pool":                              {workerVector, setIn("worker", "pool", ""), false},
	"pool with a NUL":                         {workerVector, setIn("worker", "pool", "a\x00"), false},
	"empty GPU model":                         {workerVector, setIn("worker", "nvidia_gpu_models", []string{""}), false},
	"GPU model with a NUL":                    {workerVector, setIn("worker", "nvidia_gpu_models", []string{"a\x00"}), false},
	"clu\u017fter_id, which encoding/json reads as cluster_id": {taVector, set("clu\u017fter_id", "other"), false},
}

// marker names input that no error may quote.
const marker = "MARKER00"

var quotingCases = map[string]editCase{
	"unknown field":                  {taVector, set(marker, 1), false},
	"unknown worker field":           {workerVector, setIn("worker", marker, 1), false},
	"unknown ta field":               {taVector, setIn("ta", marker, 1), false},
	"operator key that is not DER":   {taVector, set("operator_keys", []string{"-----BEGIN PUBLIC KEY-----\n" + marker + "\n-----END PUBLIC KEY-----"}), false},
	"operator_identity that is http": {taVector, set("operator_identity", "http://"+marker), false},
	"cluster_id with a NUL":          {taVector, set("cluster_id", marker+"\x00"), false},
	"unknown schema":                 {taVector, set("schema", marker), false},
}

func TestErrorsQuoteNoInput(t *testing.T) {
	anchors := anchorVectors(t)
	for name, tc := range quotingCases {
		t.Run(name, func(t *testing.T) {
			for _, err := range parseErrors(edited(t, anchors[tc.vector].Input, tc.edit)) {
				if err == nil || strings.Contains(err.Error(), marker) {
					t.Fatalf("parse error = %v, want one without %s", err, marker)
				}
			}
		})
	}
}

func edited(t *testing.T, input []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(input, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	return mustJCS(t, doc)
}

func set(key string, value any) func(map[string]any) {
	return func(doc map[string]any) { doc[key] = value }
}

func setIn(section, key string, value any) func(map[string]any) {
	return func(doc map[string]any) { doc[section].(map[string]any)[key] = value }
}

func TestSizeCap(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(anchorVectors(t)[taVector].Input, &doc); err != nil {
		t.Fatal(err)
	}
	doc["cluster_id"] = ""
	padding := maxAnchorBytes - len(mustJCS(t, doc))
	doc["cluster_id"] = strings.Repeat("c", padding)
	atCap := mustJCS(t, doc)
	if _, err := ParseTA(atCap); len(atCap) != maxAnchorBytes || err != nil {
		t.Fatalf("ParseTA of %d bytes = %v, want accepted", len(atCap), err)
	}
	if _, err := ParseTA(append(atCap, '\n')); !errors.Is(err, jcs.ErrTooLarge) {
		t.Fatalf("ParseTA of a non-canonical anchor over the cap = %v, want jcs.ErrTooLarge", err)
	}
}

func TestDigest(t *testing.T) {
	if got := Digest([]byte("abc")); got != "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("Digest of abc = %s", got)
	}
}

func mustJCS(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := jcs.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
