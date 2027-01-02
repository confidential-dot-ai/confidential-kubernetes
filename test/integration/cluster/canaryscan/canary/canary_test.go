package canary

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
)

const plantedToken = "canary-00112233445566778899aabbccddeeff"

// escapedToken reveals the token only once a JSON layer decodes it.
var escapedToken = `"\u0063` + plantedToken[1:] + `"`

func TestScanFindsTokenAtAnyNesting(t *testing.T) {
	cases := []struct {
		name     string
		response []byte
		path     string
	}{
		{
			name:     "plain JSON",
			response: jsonObject(t, plantedToken),
			path:     "response",
		},
		{
			name:     "escaped in a bare JSON string",
			response: []byte(escapedToken),
			path:     "response/json",
		},
		{
			name:     "escaped in a JSON key",
			response: []byte(`{` + escapedToken + `:1}`),
			path:     "response/json",
		},
		{
			name:     "escaped after a byte order mark",
			response: append([]byte("\xef\xbb\xbf"), `{"value":`+escapedToken+`}`...),
			path:     "response/json",
		},
		{
			name:     "escaped in the second value of JSON lines",
			response: []byte(`{"status":"ok"}` + "\n" + `{"value":` + escapedToken + "}\n"),
			path:     "response/json",
		},
		{
			name:     "after a number beyond float64 in JSON",
			response: []byte(`[1e400, ` + escapedToken + `]`),
			path:     "response/json",
		},
		{
			name:     "certificate SAN",
			response: certificatePEM(t, &x509.Certificate{DNSNames: []string{plantedToken + ".example"}}),
			path:     "response/pem",
		},
		{
			name:     "escaped in a certificate extension",
			response: certificatePEM(t, withExtension(t, []byte(escapedToken))),
			path:     "response/pem/der/der/json",
		},
		{
			name:     "second of two certificates in DER",
			response: append(certificateDER(t, &x509.Certificate{}), certificateDER(t, withExtension(t, []byte(escapedToken)))...),
			path:     "response/der/der/json",
		},
		{
			name:     "escaped in a BIT STRING",
			response: bitString(t, []byte(escapedToken)),
			path:     "response/der/json",
		},
		{
			name:     "escaped before a truncated JSON value",
			response: []byte(`{"value":` + escapedToken + "}\n" + `{"value":"trunc`),
			path:     "response/json",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			planted := newCanary(t, "secret.token", plantedToken)
			expectOnlyHit(t, tc.response, planted, tc.path)
		})
	}
}

func TestScanReportsEachCanaryOnceSortedByField(t *testing.T) {
	tokens := []string{freshToken(t), freshToken(t), freshToken(t)}
	canaries := []Canary{
		newCanary(t, "c.token", tokens[0]),
		newCanary(t, "b.token", tokens[1]),
		newCanary(t, "a.token", tokens[2]),
	}
	response := jsonObject(t, strings.Join(slices.Concat(tokens, tokens), " "))
	hits, err := Scan(response, canaries)
	if err != nil {
		t.Fatal(err)
	}
	want := []Hit{{Field: "a.token", Path: "response"}, {Field: "b.token", Path: "response"}, {Field: "c.token", Path: "response"}}
	if !slices.Equal(hits, want) {
		t.Fatalf("hits %v, want %v", hits, want)
	}
}

func TestScanRefusesAnEmptyCanarySet(t *testing.T) {
	for name, canaries := range map[string][]Canary{"nil": nil, "empty": {}, "not made by New": {{Field: "x"}}} {
		if _, err := Scan(jsonObject(t, plantedToken), canaries); err == nil {
			t.Errorf("%s canary set scanned clean", name)
		}
	}
}

func TestNewRefusesValuesThatAreNoCanary(t *testing.T) {
	for _, value := range []string{"canary-short", plantedToken + "0", "secret"} {
		if _, err := New("field", value); err == nil {
			t.Errorf("New accepted %q", value)
		}
	}
}

func TestTokenIsFresh(t *testing.T) {
	first, second := freshToken(t), freshToken(t)
	if first == second {
		t.Fatal("two tokens are equal")
	}
}

func TestScanRefusesNestingDeeperThanEightDecodings(t *testing.T) {
	leaf := []byte("leaf text")
	expectClean(t, nestedJSON(t, leaf, 8))
	response := jsonValue(t, []string{string(nestedJSON(t, []byte(escapedToken), 5)), string(nestedJSON(t, leaf, 8))})
	hits, err := Scan(response, []Canary{newCanary(t, "secret.token", plantedToken)})
	if !errors.Is(err, ErrBound) || len(hits) != 1 {
		t.Fatalf("a token 7 and a leaf 9 decodings deep: hits %v, error %v, want the hit and ErrBound", hits, err)
	}
}

func TestScanRefusesExpansionBeyondSixteenMiBInTotal(t *testing.T) {
	response := []byte(`["` + strings.Repeat("a", maxExpanded/2+1) + `"]`)
	if _, err := Scan(response, []Canary{newCanary(t, "secret.token", plantedToken)}); !errors.Is(err, ErrBound) {
		t.Fatalf("error %v, want ErrBound", err)
	}
}

// expectOnlyHit also scans for a fresh absent token and expects planted alone, at path.
func expectOnlyHit(t *testing.T, response []byte, planted Canary, path string) {
	t.Helper()
	hits, err := Scan(response, []Canary{planted, newCanary(t, "other.token", freshToken(t))})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].Field != planted.Field || hits[0].Path != path {
		t.Fatalf("hits %v, want only %s at %s", hits, planted.Field, path)
	}
}

func expectClean(t *testing.T, response []byte) {
	t.Helper()
	hits, err := Scan(response, []Canary{newCanary(t, "secret.token", plantedToken)})
	if err != nil || len(hits) > 0 {
		t.Fatalf("hits %v, error %v", hits, err)
	}
}

func newCanary(t *testing.T, field, value string) Canary {
	t.Helper()
	c, err := New(field, value)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func freshToken(t *testing.T) string {
	t.Helper()
	token, err := Token()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func jsonObject(t *testing.T, value string) []byte {
	t.Helper()
	return jsonValue(t, map[string]string{"value": value})
}

func jsonValue(t *testing.T, value any) []byte {
	t.Helper()
	doc, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func nestedJSON(t *testing.T, data []byte, layers int) []byte {
	t.Helper()
	for range layers {
		data = jsonValue(t, string(data))
	}
	return data
}

func bitString(t *testing.T, data []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(asn1.BitString{Bytes: data, BitLength: 8 * len(data)})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func withExtension(t *testing.T, value []byte) *x509.Certificate {
	t.Helper()
	extension, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return &x509.Certificate{
		ExtraExtensions: []pkix.Extension{
			{
				Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1},
				Value: extension,
			},
		},
	}
}

func certificatePEM(t *testing.T, template *x509.Certificate) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certificateDER(t, template),
	})
}

func certificateDER(t *testing.T, template *x509.Certificate) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(1)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
