package canary

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Bump: copy test-vectors/proof-schemas.json from the spec and update this digest.
const proofSchemasSHA256 = "4760ca50286cc5c68af8ebff6216ac6d1948a4e5f929ef93b4e0a2072090d067"

const (
	plantedToken = "canary-00112233445566778899aabbccddeeff"
	plantedIPv4  = "192.0.2.10"
	plantedIPv6  = "2001:db8::10"
)

// escapedToken reveals the token only once a JSON or escape layer decodes it.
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
			name:     "escaped after a byte order mark in JSON over a third of the size bound",
			response: append([]byte("\xef\xbb\xbf"), `["`+strings.Repeat(" ", maxExpanded*2/5)+`",`+escapedToken+`]`...),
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
		{
			name:     "base64 in JSON",
			response: jsonObject(t, base64.StdEncoding.EncodeToString([]byte(plantedToken))),
			path:     "response",
		},
		{
			name:     "base64url without padding",
			response: []byte(base64.RawURLEncoding.EncodeToString(jsonObject(t, plantedToken))),
			path:     "response",
		},
		{
			name:     "base64 in base64 in a certificate extension",
			response: certificatePEM(t, withExtension(t, nestedBase64([]byte(plantedToken), 2))),
			path:     "response/pem/der/der/base64",
		},
		{
			name:     "certificate in base64url without padding",
			response: certificateInBase64URL(t, withExtension(t, nestedBase64([]byte(plantedToken), 2))),
			path:     "response/base64/der/der/base64",
		},
		{
			name:     "padded base64 in base64 ending in a newline",
			response: append(nestedBase64([]byte(plantedToken), 2), '\n'),
			path:     "response/base64",
		},
		{
			name:     "base64 in base64 behind a key in text",
			response: append([]byte("body="), nestedBase64([]byte(plantedToken), 2)...),
			path:     "response/base64",
		},
		{
			name:     "line-wrapped base64 in base64 in a PEM block without its end line",
			response: append([]byte("-----BEGIN DATA-----\n"), wrapped(string(nestedBase64([]byte(plantedToken), 3)), 64, "\n")...),
			path:     "response/base64/base64",
		},
		{
			name:     "base64url behind a word, at byte offset 2",
			response: jsonObject(t, "id"+base64.URLEncoding.EncodeToString([]byte("xy"+plantedToken))),
			path:     "response",
		},
		{
			name:     "certificate DER whose subject holds a PEM marker",
			response: certificateDER(t, withSubject(withExtension(t, nestedBase64([]byte(plantedToken), 2)), "-----BEGIN ")),
			path:     "response/der/der/base64",
		},
		{
			name:     "base64 in base64 on the line after a word",
			response: []byte("log\n" + string(nestedBase64([]byte(plantedToken), 2))),
			path:     "response/base64",
		},
		{
			name:     "PEM behind a label, its last line full width",
			response: append([]byte("cert="), fullLastLinePEM(t, withExtension(t, nestedBase64([]byte(plantedToken), 2)))...),
			path:     "response/pem/der/der/base64",
		},
		{
			name:     "indented PEM in YAML",
			response: indented(certificatePEM(t, withExtension(t, nestedBase64([]byte(plantedToken), 2)))),
			path:     "response/pem/der/der/base64",
		},
		{
			name:     "base64 behind words that end in - and _",
			response: []byte("nonce_sha256-" + base64.StdEncoding.EncodeToString(append([]byte{0xff, 0xff, 0xff}, nestedBase64([]byte(plantedToken), 1)...))),
			path:     "response/base64",
		},
		{
			name:     "second of two line-wrapped values",
			response: []byte(wrapped(base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 101)), 32, "\n") + wrapped(string(nestedBase64([]byte(plantedToken), 3)), 32, "\n")),
			path:     "response/base64/base64",
		},
		{
			name:     "escaped in the second of two PEM certificates",
			response: append(certificatePEM(t, &x509.Certificate{}), certificatePEM(t, withExtension(t, []byte(escapedToken)))...),
			path:     "response/pem/der/der/json",
		},
		{
			name:     "base64 in base64 on the line after an escaped word",
			response: []byte(`C:\Users\xavier` + "\n" + string(nestedBase64([]byte(plantedToken), 2))),
			path:     "response/base64",
		},
		{
			name:     "base64 behind a word that ends in a dash, also valid base64url",
			response: []byte("sha384-" + string(base64URLValid(t, nestedBase64([]byte(plantedToken), 3)))),
			path:     "response/base64/base64",
		},
		{
			name:     "base64url with - and _ behind words that end in _ and -",
			response: []byte("nonce_sha256-" + base64.RawURLEncoding.EncodeToString(append(nestedBase64([]byte(plantedToken), 1), 0xff, 0xff, 0xff))),
			path:     "response/base64",
		},
		{
			name:     "base64 with / behind uppercase words that end in a dash",
			response: []byte("SHA-256-" + base64.StdEncoding.EncodeToString(append([]byte{0xff, 0xff, 0xff}, nestedBase64([]byte(plantedToken), 1)...))),
			path:     "response/base64",
		},
		{
			name:     "base64 without padding on the line before a word",
			response: []byte(base64.RawStdEncoding.EncodeToString(nestedBase64([]byte(plantedToken), 1)) + "\nlog\n"),
			path:     "response/base64",
		},
		{
			name:     "base64 with / on the line before a word with a dash",
			response: []byte(base64.RawStdEncoding.EncodeToString(append([]byte{0xff, 0xff, 0xff}, nestedBase64([]byte(plantedToken), 1)...)) + "\na-b\n"),
			path:     "response/base64",
		},
		{
			name:     "base64 in base64 in base64, none padded, on the line before a word",
			response: append(nestedBase64([]byte(plantedToken+strings.Repeat(".", 15)), 3), "\neof"...),
			path:     "response/base64/base64",
		},
		{
			name:     "base64 in base64 in base64, none padded, on the line before a word that decodes strictly with it",
			response: append(nestedBase64([]byte(plantedToken+strings.Repeat(".", 15)), 3), "\ndone"...),
			path:     "response/base64/base64",
		},
		{
			name:     "base64 wrapped at 4 characters per line",
			response: []byte(wrapped(base64.StdEncoding.EncodeToString([]byte(plantedToken)), 4, "\n")),
			path:     "response/base64",
		},
		{
			name:     "line-wrapped base64 in base64 in base64 behind a word that ends in a dash",
			response: []byte("sha256-" + wrapped(string(nestedBase64([]byte(plantedToken), 3)), 32, "\n")),
			path:     "response/base64/base64",
		},
		{
			name:     "line-wrapped base64 in base64 in base64 on the lines after a wider wrapped value",
			response: []byte(wrapped(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 60)), 40, "\n") + wrapped(string(nestedBase64([]byte(plantedToken), 3)), 32, "\n")),
			path:     "response/base64/base64",
		},
		{
			name:     "line-wrapped base64 in base64 in base64 before a line that ends in a percent sign",
			response: []byte(wrapped(string(nestedBase64([]byte(plantedToken), 3)), 32, "\n") + "100% done\n"),
			path:     "response/base64/base64",
		},
		{
			name:     "line-wrapped base64 in base64 in base64 after a longer line of letters",
			response: []byte(strings.Repeat("w", 40) + "\n" + wrapped(string(nestedBase64([]byte(plantedToken), 3)), 32, "\n")),
			path:     "response/base64/base64",
		},
		{
			name:     "gzip in a certificate extension",
			response: certificatePEM(t, withExtension(t, gzipped(t, repeatedToken(t)))),
			path:     "response/pem/der/der/gzip",
		},
		{
			name:     "gzip in base64url without padding",
			response: gzipInBase64URL(t, repeatedToken(t)),
			path:     "response/base64/gzip",
		},
		{
			name:     "gzip in a BIT STRING",
			response: bitString(t, gzipped(t, repeatedToken(t))),
			path:     "response/der/gzip",
		},
		{
			name:     "gzip in a JWT payload",
			response: jsonObject(t, jwt(gzipped(t, repeatedToken(t)))),
			path:     "response/json/base64/gzip",
		},
		{
			name:     "base64 gzip behind a key in text",
			response: []byte("body=" + base64.StdEncoding.EncodeToString(gzipped(t, repeatedToken(t)))),
			path:     "response/base64/gzip",
		},
		{
			name:     "base64 gzip in a data URL",
			response: jsonObject(t, "data:application/gzip;base64,"+base64.StdEncoding.EncodeToString(gzipped(t, repeatedToken(t)))),
			path:     "response/json/base64/gzip",
		},
		{
			name:     "line-wrapped base64 of base64 gzip",
			response: []byte(wrapped(string(nestedBase64(gzipped(t, repeatedToken(t)), 2)), 64, "\n")),
			path:     "response/base64/base64/gzip",
		},
		{
			name:     "line-wrapped base64 gzip after a MIME header",
			response: mimeBody(gzipped(t, repeatedToken(t))),
			path:     "response/base64/gzip",
		},
		{
			name:     "percent-encoded base64 gzip in a query",
			response: jsonObject(t, "/attest?body="+url.QueryEscape(base64.StdEncoding.EncodeToString(gzipped(t, repeatedToken(t))))),
			path:     "response/json/percent/base64/gzip",
		},
		{
			name:     "base64 gzip with escaped slashes in JSON",
			response: []byte(`{"value":"` + strings.ReplaceAll(base64.StdEncoding.EncodeToString(gzipped(t, repeatedToken(t))), "/", `\/`) + `"}`),
			path:     "response/json/base64/gzip",
		},
		{
			name:     "percent-encoded certificate in JSON",
			response: jsonObject(t, string(percentEncoded(certificatePEM(t, withExtension(t, gzipped(t, repeatedToken(t))))))),
			path:     "response/json/percent/pem/der/der/gzip",
		},
		{
			name:     "percent-encoded certificate beside a stray percent",
			response: jsonObject(t, "100%zz\n"+string(percentEncoded(certificatePEM(t, withExtension(t, gzipped(t, repeatedToken(t))))))),
			path:     "response/json/percent/pem/der/der/gzip",
		},
		{
			name:     "escaped in JSON after HTTP headers",
			response: []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"value\":" + escapedToken + "}"),
			path:     "response/escape",
		},
		{
			name:     "Go-quoted PEM with the token in its SAN",
			response: []byte(fmt.Sprintf("error: bad chain %q\n", certificatePEM(t, &x509.Certificate{DNSNames: []string{plantedToken + ".example"}}))),
			path:     "response/escape/pem",
		},
		{
			name:     "percent-encoded certificate beside a Latin-1 byte",
			response: append([]byte("caf\xe9 "), percentEncoded(certificatePEM(t, withExtension(t, gzipped(t, repeatedToken(t)))))...),
			path:     "response/percent/pem/der/der/gzip",
		},
		{
			name:     "base64 gzip after a form feed escape in JSON behind a prefix",
			response: []byte(`data: {"value":"\f` + base64.StdEncoding.EncodeToString(gzipped(t, repeatedToken(t))) + `"}`),
			path:     "response/escape/base64/gzip",
		},
		{
			name:     "percent escape after backspace and form feed escapes in JSON behind a prefix",
			response: []byte(`data: {"a":"\b\f","b":"\u0025` + hex.EncodeToString([]byte(plantedToken[:1])) + plantedToken[1:] + `"}`),
			path:     "response/escape/percent",
		},
		{
			name:     "percent escape after a terminal color code in JSON behind a prefix",
			response: []byte(`data: {"value":"\u001b[31m\u0025` + hex.EncodeToString([]byte(plantedToken[:1])) + plantedToken[1:] + `"}`),
			path:     "response/escape/percent",
		},
		{
			name:     "lowercase hex in an error",
			response: jsonObject(t, "unknown key "+hex.EncodeToString([]byte(plantedToken))),
			path:     "response",
		},
		{
			name:     "uppercase hex in an error",
			response: jsonObject(t, "unknown key "+strings.ToUpper(hex.EncodeToString([]byte(plantedToken)))),
			path:     "response",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			planted := newCanary(t, "secret.token", plantedToken)
			expectOnlyHit(t, tc.response, planted, tc.path)
		})
	}
}

func TestScanFindsAddressInTextAndBinary(t *testing.T) {
	ipv4 := net.ParseIP(plantedIPv4)
	ipv6 := net.ParseIP(plantedIPv6)
	cases := []struct {
		name     string
		value    string
		response []byte
		path     string
	}{
		{
			name:     "IPv4 text in a CIDR",
			value:    plantedIPv4,
			response: jsonObject(t, plantedIPv4+"/32"),
			path:     "response",
		},
		{
			name:     "IPv4 4-byte form in a certificate SAN",
			value:    plantedIPv4,
			response: certificatePEM(t, &x509.Certificate{IPAddresses: []net.IP{ipv4}}),
			path:     "response/pem",
		},
		{
			name:     "IPv4 4-byte form in hex",
			value:    plantedIPv4,
			response: jsonObject(t, "peer "+hex.EncodeToString(ipv4.To4())),
			path:     "response",
		},
		{
			name:     "IPv4 4-byte form in base64",
			value:    plantedIPv4,
			response: jsonObject(t, base64.StdEncoding.EncodeToString(ipv4.To4())),
			path:     "response/json/base64",
		},
		{
			name:     "IPv4 16-byte form in base64",
			value:    plantedIPv4,
			response: jsonObject(t, base64.StdEncoding.EncodeToString(ipv4.To16())),
			path:     "response",
		},
		{
			name:     "IPv6 text in a CIDR",
			value:    plantedIPv6,
			response: jsonObject(t, plantedIPv6+"/128"),
			path:     "response",
		},
		{
			name:     "IPv6 text percent-encoded",
			value:    plantedIPv6,
			response: jsonObject(t, string(percentEncoded([]byte(plantedIPv6)))),
			path:     "response/json/percent",
		},
		{
			name:     "IPv6 16-byte form in a certificate SAN",
			value:    plantedIPv6,
			response: certificatePEM(t, &x509.Certificate{IPAddresses: []net.IP{ipv6}}),
			path:     "response/pem",
		},
		{
			name:     "IPv6 16-byte form in uppercase hex",
			value:    plantedIPv6,
			response: jsonObject(t, "peer "+strings.ToUpper(hex.EncodeToString(ipv6))),
			path:     "response",
		},
		{
			name:     "IPv6 16-byte form in base64 behind a word",
			value:    plantedIPv6,
			response: jsonObject(t, "ip"+base64.StdEncoding.EncodeToString(ipv6)),
			path:     "response",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			planted := newCanary(t, "infra.peer", tc.value)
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
	refused := []string{"10.0.0.1", "192.0.3.1", "2001:db9::1", "3fff:1000::1", "2001:DB8::10", "canary-short", plantedToken + "0", "secret"}
	for _, value := range refused {
		if _, err := New("field", value); err == nil {
			t.Errorf("New accepted %q", value)
		}
	}
	for _, value := range []string{"192.0.2.255", "198.51.100.1", "203.0.113.254", "2001:db8:ffff::1", "3fff:fff::1"} {
		if _, err := New("field", value); err != nil {
			t.Errorf("New refused %q", value)
		}
	}
}

func TestTokenIsFresh(t *testing.T) {
	first, second := freshToken(t), freshToken(t)
	if first == second {
		t.Fatal("two tokens are equal")
	}
}

func TestScanFindsNoCanaryInSpecAttestBundles(t *testing.T) {
	canaries := []Canary{
		newCanary(t, "first.token", freshToken(t)),
		newCanary(t, "second.token", freshToken(t)),
		newCanary(t, "ipv4.peer", "203.0.113.77"),
		newCanary(t, "ipv6.peer", "2001:db8:77::1"),
	}
	scanned := 0
	for _, vector := range specVectors(t) {
		if vector.Schema != "attest.schema.json" {
			continue
		}
		scanned++
		hits, err := Scan(vector.Input, canaries)
		if err != nil || len(hits) > 0 {
			t.Errorf("%s: hits %v, error %v", vector.Name, hits, err)
		}
	}
	if scanned != 13 {
		t.Fatalf("scanned %d attest bundles, want 13", scanned)
	}
}

func TestScanPassesAStrayPercent(t *testing.T) {
	expectClean(t, jsonObject(t, "100% done"))
}

func TestScanPassesGzipThatStoresAPercentEscape(t *testing.T) {
	expectClean(t, storedGzip(t, []byte("100%20done")))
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

func TestScanRefusesDERNestedDeeperThan64Elements(t *testing.T) {
	expectClean(t, nestedSequences(t, 64))
	canaries := []Canary{newCanary(t, "secret.token", plantedToken)}
	if _, err := Scan(nestedSequences(t, 65), canaries); !errors.Is(err, ErrBound) {
		t.Fatalf("65 elements deep: error %v, want ErrBound", err)
	}
}

func TestScanRefusesJSONNestedDeeperThan64ArraysOrObjects(t *testing.T) {
	planted := newCanary(t, "secret.token", plantedToken)
	expectOnlyHit(t, nestedValues(64, "[", "]"), planted, "response/json")
	expectOnlyHit(t, nestedValues(64, `{"a":`, "}"), planted, "response/json")
	expectClean(t, []byte("["+strings.Repeat("[],", 64)+"[]]"))
	deeper := [][]byte{nestedValues(65, "[", "]"), nestedValues(65, `{"a":`, "}"), nestedValues(10001, "[", "]")}
	for _, response := range deeper {
		if _, err := Scan(response, []Canary{planted}); !errors.Is(err, ErrBound) {
			t.Errorf("%d-byte response: error %v, want ErrBound", len(response), err)
		}
	}
}

func TestScanRefusesJSONNestedDeeperThan64ArraysInAValueCutShort(t *testing.T) {
	value := base64.RawStdEncoding.EncodeToString(nestedValues(65, "[", "]"))
	value += strings.Repeat("A", (4-len(value)%4)%4)
	_, err := Scan([]byte(value+"\nx"), []Canary{newCanary(t, "secret.token", plantedToken)})
	if !errors.Is(err, ErrBound) {
		t.Fatalf("JSON 65 arrays deep in a value cut short: error %v, want ErrBound", err)
	}
}

func TestScanRefusesExpansionBeyondSixteenMiBInTotal(t *testing.T) {
	response := []byte(`["` + strings.Repeat("a", maxExpanded/2+1) + `"]`)
	if _, err := Scan(response, []Canary{newCanary(t, "secret.token", plantedToken)}); !errors.Is(err, ErrBound) {
		t.Fatalf("error %v, want ErrBound", err)
	}
}

// The layers of this response total 12 MiB once and 18 MiB when its repeated
// string is decoded each time it occurs.
func TestScanCountsARepeatedLayerOnce(t *testing.T) {
	value := jsonValue(t, strings.Repeat(" ", 3<<20))
	expectClean(t, jsonValue(t, []string{string(value), string(value)}))
}

func TestScanAllocatesLinearlyInARunOfLeadingWords(t *testing.T) {
	response := []byte(strings.Repeat("a-", 4000))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	expectClean(t, response)
	runtime.ReadMemStats(&after)
	if perByte := (after.TotalAlloc - before.TotalAlloc) / uint64(len(response)); perByte > 1024 {
		t.Fatalf("Scan allocated %d bytes per response byte, want at most 1024", perByte)
	}
}

func TestScanRefusesDamagedGzip(t *testing.T) {
	damaged := gzipped(t, repeatedToken(t))[:20]
	if _, err := Scan(damaged, []Canary{newCanary(t, "secret.token", plantedToken)}); err == nil {
		t.Fatal("a damaged gzip stream scanned clean")
	}
}

func TestScanFindsGzipBesideALabelOrWordBeforeAnErrorInAPiece(t *testing.T) {
	gz := gzipped(t, repeatedToken(t))
	if len(gz)%3 != 0 {
		t.Fatal("gzip length is not a multiple of 3; change the planted token")
	}
	encoded := base64.StdEncoding.EncodeToString(gz)
	for _, response := range []string{"sha256-" + wrapped(encoded, 16, "\n"), wrapped(encoded, 4, "\n") + "done"} {
		hits, err := Scan([]byte(response), []Canary{newCanary(t, "secret.token", plantedToken)})
		if len(hits) != 1 || err == nil {
			t.Errorf("%d-byte response: hits %v, error %v, want the hit and the error", len(response), hits, err)
		}
	}
}

func TestScanRefusesDamagedGzipItAlsoFoundCutShort(t *testing.T) {
	damaged := base64.RawStdEncoding.EncodeToString(gzipped(t, repeatedToken(t))[:21])
	response := jsonValue(t, []string{damaged + "\nx", damaged})
	if _, err := Scan(response, []Canary{newCanary(t, "secret.token", plantedToken)}); err == nil {
		t.Fatal("a damaged gzip stream scanned clean after a value that holds it cut short")
	}
}

func TestScanRefusesAGzipBomb(t *testing.T) {
	bomb := gzipped(t, make([]byte, maxExpanded+1))
	if _, err := Scan(bomb, []Canary{newCanary(t, "secret.token", plantedToken)}); !errors.Is(err, ErrBound) {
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

// repeatedToken compresses well enough that the stream does not hold the token as is.
func repeatedToken(t *testing.T) []byte {
	t.Helper()
	return jsonObject(t, strings.Repeat(plantedToken, 4))
}

// gzipped fails when the compressed stream stores the planted token as is.
func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte(plantedToken)) {
		t.Fatal("gzip stored the planted token uncompressed")
	}
	return buf.Bytes()
}

// gzipInBase64URL fails unless the encoding uses a character only base64url has.
func gzipInBase64URL(t *testing.T, data []byte) []byte {
	t.Helper()
	encoded := base64.RawURLEncoding.EncodeToString(gzipped(t, data))
	if !strings.ContainsAny(encoded, "-_") {
		t.Fatal("encoding has no base64url-only character; change the planted token")
	}
	return []byte(encoded)
}

func jwt(payload []byte) string {
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
}

func mimeBody(data []byte) []byte {
	header := "Content-Type: application/gzip\r\nContent-Transfer-Encoding: base64\r\n\r\n"
	return []byte(header + wrapped(base64.StdEncoding.EncodeToString(data), 76, "\r\n"))
}

// percentEncoded escapes every byte other than a letter or a digit.
func percentEncoded(data []byte) []byte {
	var encoded strings.Builder
	for _, b := range data {
		if isAlphanumeric(b) {
			encoded.WriteByte(b)
		} else {
			fmt.Fprintf(&encoded, "%%%02X", b)
		}
	}
	return []byte(encoded.String())
}

func isAlphanumeric(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}

func storedGzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// certificateInBase64URL encodes a certificate whose encoding has a character only base64url has.
func certificateInBase64URL(t *testing.T, template *x509.Certificate) []byte {
	t.Helper()
	for {
		encoded := base64.RawURLEncoding.EncodeToString(certificateDER(t, template))
		if strings.ContainsAny(encoded, "-_") {
			return []byte(encoded)
		}
	}
}

// fullLastLinePEM encodes a certificate whose DER length is a multiple of 48,
// so the last line of its PEM body is full width.
func fullLastLinePEM(t *testing.T, template *x509.Certificate) []byte {
	t.Helper()
	for i := range 1000 {
		template.DNSNames = []string{strings.Repeat("a", 1+i%48) + ".example"}
		if der := certificateDER(t, template); len(der)%48 == 0 {
			return pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: der,
			})
		}
	}
	t.Fatal("no certificate length is a multiple of 48")
	return nil
}

func indented(data []byte) []byte {
	return []byte("chain: |\n  " + strings.ReplaceAll(strings.TrimSuffix(string(data), "\n"), "\n", "\n  ") + "\n")
}

// base64URLValid fails when encoded has a character only base64 has.
func base64URLValid(t *testing.T, encoded []byte) []byte {
	t.Helper()
	if bytes.ContainsAny(encoded, "+/") {
		t.Fatal("encoding has a base64-only character; change the planted token")
	}
	return encoded
}

func nestedBase64(data []byte, layers int) []byte {
	for range layers {
		data = []byte(base64.StdEncoding.EncodeToString(data))
	}
	return data
}

func wrapped(encoded string, width int, lineBreak string) string {
	var lines []string
	for len(encoded) > width {
		lines = append(lines, encoded[:width])
		encoded = encoded[width:]
	}
	return strings.Join(append(lines, encoded), lineBreak) + lineBreak
}

func withSubject(template *x509.Certificate, commonName string) *x509.Certificate {
	template.Subject = pkix.Name{CommonName: commonName}
	return template
}

func nestedValues(levels int, open, close string) []byte {
	return []byte(strings.Repeat(open, levels) + escapedToken + strings.Repeat(close, levels))
}

func nestedSequences(t *testing.T, levels int) []byte {
	t.Helper()
	der := []byte{0x05, 0x00}
	for range levels {
		var err error
		sequence := asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: der}
		if der, err = asn1.Marshal(sequence); err != nil {
			t.Fatal(err)
		}
	}
	return der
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

type specVector struct {
	Name   string          `json:"name"`
	Schema string          `json:"schema"`
	Input  json.RawMessage `json:"input"`
}

func specVectors(t *testing.T) []specVector {
	t.Helper()
	data, err := os.ReadFile("testdata/proof-schemas.json")
	if err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(data); hex.EncodeToString(digest[:]) != proofSchemasSHA256 {
		t.Fatal("testdata/proof-schemas.json does not match its pinned digest")
	}
	var vectors struct {
		Cases []specVector `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors.Cases
}
