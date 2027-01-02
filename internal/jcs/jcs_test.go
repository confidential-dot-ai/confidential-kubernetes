package jcs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

// Bump: re-copy test-vectors/canonical.json from github.com/confidential-dot-ai/attestation-spec at a new commit, then update specCommit and specVectorsSHA256.
const (
	specCommit        = "0c56475593261e5c5c97decb8aa2ac47d0c2f415"
	specVectorsSHA256 = "1424002114ecb5959695befbe1748391deb8c32756ec59fa65cff395037d1a2f"
)

type vectorCase struct {
	Name  string `json:"name"`
	Input struct {
		Raw string `json:"raw"`
	} `json:"input"`
	Expected struct {
		Canonical bool   `json:"canonical"`
		Error     string `json:"error"`
		JCS       string `json:"jcs"`
	} `json:"expected"`
}

func readSpecVectors(t *testing.T) []vectorCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "canonical.json"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != specVectorsSHA256 {
		t.Fatalf("testdata/canonical.json is not the copy from spec commit %s", specCommit)
	}
	var vectors struct {
		Cases []vectorCase `json:"cases"`
	}
	if err := strictjson.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("decode testdata/canonical.json: %v", err)
	}
	return vectors.Cases
}

func TestSpecVectors(t *testing.T) {
	for _, tc := range readSpecVectors(t) {
		t.Run(tc.Name, func(t *testing.T) {
			raw := []byte(tc.Input.Raw)
			if tc.Expected.Error != "" {
				requireNoCanonicalForm(t, raw)
				return
			}
			canonical, err := Canonicalize(raw)
			if err != nil || string(canonical) != tc.Expected.JCS {
				t.Fatal("canonical bytes differ from the vector")
			}
			err = RequireCanonical(raw)
			if tc.Expected.Canonical && err != nil {
				t.Fatalf("RequireCanonical = %v, want nil", err)
			}
			if !tc.Expected.Canonical && !errors.Is(err, ErrNotCanonical) {
				t.Fatalf("RequireCanonical = %v, want ErrNotCanonical", err)
			}
		})
	}
}

const testMaxBytes = 1 << 20

func TestUnmarshalExactIntoAnyFollowsSpecVectors(t *testing.T) {
	for _, tc := range readSpecVectors(t) {
		t.Run(tc.Name, func(t *testing.T) {
			var value any
			err := UnmarshalExact([]byte(tc.Input.Raw), testMaxBytes, &value)
			switch {
			case tc.Expected.Error != "":
				requireInvalidJSONError(t, err)
			case tc.Expected.Canonical && err != nil:
				t.Fatalf("UnmarshalExact = %v, want nil", err)
			case !tc.Expected.Canonical && !errors.Is(err, ErrNotCanonical):
				t.Fatalf("UnmarshalExact = %v, want ErrNotCanonical", err)
			}
		})
	}
}

type kindDocument struct {
	Kind string `json:"kind"`
}

type numberDocument struct {
	F float64 `json:"f"`
	I int64   `json:"i"`
}

func TestUnmarshalExact(t *testing.T) {
	raw := []byte(`{"f":2,"i":9007199254740991}`)
	var doc numberDocument
	if err := UnmarshalExact(raw, len(raw), &doc); err != nil || doc != (numberDocument{F: 2, I: 9007199254740991}) {
		t.Fatalf("UnmarshalExact = %+v, %v", doc, err)
	}
}

func TestUnmarshalExactChecksTheCapBeforeParsing(t *testing.T) {
	invalid := []byte(`{"kind":`)
	var doc kindDocument
	if err := UnmarshalExact(invalid, len(invalid)-1, &doc); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("UnmarshalExact of invalid JSON one byte over the cap = %v, want ErrTooLarge", err)
	}
}

func TestUnmarshalExactRefusesNonCanonicalTextBeforeDecoding(t *testing.T) {
	cases := map[string]string{
		"space after the brace":      `{ "kind":"a"}`,
		"escaped key":                `{"\u006bind":"a"}`,
		"escaped value":              `{"kind":"\u0061"}`,
		"trailing line feed":         "{\"kind\":\"a\"}\n",
		"miscased key after a space": `{ "Kind":"a"}`,
		"wrong type after a space":   `{ "kind":1}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			var doc kindDocument
			err := UnmarshalExact([]byte(raw), testMaxBytes, &doc)
			if !errors.Is(err, ErrNotCanonical) || doc != (kindDocument{}) {
				t.Fatalf("UnmarshalExact = %+v, %v, want ErrNotCanonical and no decode", doc, err)
			}
		})
	}
}

func TestUnmarshalExactRefusesCanonicalTextThatIsNotTheValueEncoding(t *testing.T) {
	cases := map[string]string{
		"miscased key":                        `{"Kind":"b"}`,
		"U+212A KELVIN SIGN lowercases to k":  "{\"kind\":\"a\",\"\u212aind\":\"b\"}",
		"upper-case key beside the exact key": `{"KIND":"b","kind":"a"}`,
		"null for a string field":             `{"kind":null}`,
		"absent field without omitempty":      `{}`,
		"unknown field":                       `{"kind":"a","other":1}`,
		"number for a string field":           `{"kind":1}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			var doc kindDocument
			if err := UnmarshalExact([]byte(raw), testMaxBytes, &doc); !errors.Is(err, ErrNotExact) {
				t.Fatalf("UnmarshalExact = %v, want ErrNotExact", err)
			}
		})
	}
}

type nullableDocument struct {
	A any               `json:"a"`
	M map[string]string `json:"m"`
	O string            `json:"o,omitempty"`
	P *string           `json:"p"`
	S []string          `json:"s"`
	Z *string           `json:"z,omitzero"`
}

func TestUnmarshalExactAcceptsNullAndAbsenceOnlyWhereTheValueEncodesThem(t *testing.T) {
	var doc nullableDocument
	if err := UnmarshalExact([]byte(`{"a":null,"m":null,"p":null,"s":null}`), testMaxBytes, &doc); err != nil {
		t.Fatalf("UnmarshalExact = %v, want null interface, map, pointer and slice and absent omitempty and omitzero fields accepted", err)
	}
	for _, raw := range []string{
		`{"a":null,"m":null,"o":null,"p":null,"s":null}`,
		`{"a":null,"m":null,"o":"","p":null,"s":null}`,
		`{"a":null,"m":null,"p":null,"s":null,"z":null}`,
	} {
		if err := UnmarshalExact([]byte(raw), testMaxBytes, &doc); !errors.Is(err, ErrNotExact) {
			t.Errorf("UnmarshalExact(%s) = %v, want ErrNotExact", raw, err)
		}
	}
}

func TestUnmarshalExactRefusesOtherEncodingsOfANumberDocument(t *testing.T) {
	cases := []string{
		`{"i":1,"f":1}`,
		`{"f":1.0,"i":1}`,
		`{"f":1e0,"i":1}`,
		`{"f":1,"i":-0}`,
		`{"f":1,"i":-1}`,
		`{"f":-2,"i":1}`,
		`{"f":1,"i":9007199254740992}`,
		`{"f":1,"i":1,"i":1}`,
		`{"f":1,"i":1}{}`,
	}
	for _, raw := range cases {
		var doc numberDocument
		if err := UnmarshalExact([]byte(raw), testMaxBytes, &doc); err == nil {
			t.Errorf("UnmarshalExact(%s) = nil, want an error", raw)
		}
	}
}

func TestUnmarshalExactErrorsQuoteNoInput(t *testing.T) {
	cases := map[string]string{
		"unknown key":          `{"SECRETKEY":1,"f":1,"i":1}`,
		"int8 overflow":        `{"f":1,"i":9007199254740991}`,
		"string for a float64": `{"f":"SECRETVALUE","i":1}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			var doc struct {
				F float64 `json:"f"`
				I int8    `json:"i"`
			}
			err := UnmarshalExact([]byte(raw), testMaxBytes, &doc)
			if !errors.Is(err, ErrNotExact) || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "9007") {
				t.Fatalf("UnmarshalExact = %v, want ErrNotExact quoting no input", err)
			}
		})
	}
}

type unencodable struct{}

func (*unencodable) UnmarshalJSON([]byte) error { return nil }

func (unencodable) MarshalJSON() ([]byte, error) { return nil, errors.New("unencodable") }

func TestUnmarshalExactRefusesAValueMarshalCannotEncode(t *testing.T) {
	var doc struct {
		V unencodable `json:"v"`
	}
	if err := UnmarshalExact([]byte(`{"v":1}`), testMaxBytes, &doc); !errors.Is(err, ErrNotExact) {
		t.Fatalf("UnmarshalExact = %v, want ErrNotExact", err)
	}
}

func TestUnmarshalExactAcceptsEveryStringMarshalWrites(t *testing.T) {
	var runes []rune
	for r := rune(0); r < 0x80; r++ {
		runes = append(runes, r)
	}
	want := kindDocument{Kind: string(append(runes, '\u2028', '\u2029', 'é', '😀'))}
	raw, err := Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var doc kindDocument
	if err := UnmarshalExact(raw, len(raw), &doc); err != nil || doc != want {
		t.Fatalf("UnmarshalExact = %+v, %v", doc, err)
	}
}

var encodedElements int

type countedElement struct {
	Kind string `json:"kind"`
}

func (e countedElement) MarshalJSON() ([]byte, error) {
	encodedElements++
	return Marshal(kindDocument(e))
}

func TestUnmarshalExactStopsEncodingOnceLongerThanRaw(t *testing.T) {
	const elements = 100000
	raw := []byte("[{}" + strings.Repeat(",{}", elements-1) + "]")
	var doc []countedElement
	encodedElements = 0
	if err := UnmarshalExact(raw, testMaxBytes, &doc); !errors.Is(err, ErrNotExact) {
		t.Fatalf("UnmarshalExact = %v, want ErrNotExact", err)
	}
	if encodedElements > elements/2 {
		t.Fatalf("encoded %d of %d elements, want the encode to stop near len(raw)", encodedElements, elements)
	}
}

func requireInvalidJSONError(t *testing.T, err error) {
	t.Helper()
	if err == nil || errors.Is(err, ErrNotExact) || errors.Is(err, ErrNotCanonical) || errors.Is(err, ErrTooLarge) {
		t.Fatalf("UnmarshalExact = %v, want an invalid JSON error", err)
	}
}

func TestCanonicalize(t *testing.T) {
	cases := map[string]struct {
		raw  string
		want string
	}{
		"largest and smallest JSON uint": {
			raw:  `[9007199254740991,0]`,
			want: `[9007199254740991,0]`,
		},
		"astral key sorts before U+E000 in UTF-16 order, after it in code point order": {
			raw:  "{\"\uE000\":1,\"\U0001F600\":2}",
			want: "{\"\U0001F600\":2,\"\uE000\":1}",
		},
		"astral key sorts after a key below U+D800": {
			raw:  "{\"\U0001F600\":2,\"\u00e9\":1}",
			want: "{\"\u00e9\":1,\"\U0001F600\":2}",
		},
		"unneeded escapes become literal; C0 controls use lowercase hex": {
			raw:  `"\u0041\/\u001F\u000a\u2028<>&"`,
			want: `"A/\u001f\n` + "\u2028" + `<>&"`,
		},
		"short escapes, NUL and DEL": {
			raw:  `"\"\\\b\f\r\t\u0000\u007f"`,
			want: `"\"\\\b\f\r\t\u0000` + "\x7f" + `"`,
		},
		"objects in an array sort their members and keep element order": {
			raw:  `[{"b":1,"a":2},{"d":1,"c":2}]`,
			want: `[{"a":2,"b":1},{"c":2,"d":1}]`,
		},
		"whitespace": {
			raw:  " { \"a\" : [ true , null ] }\n",
			want: `{"a":[true,null]}`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := Canonicalize([]byte(tc.raw))
			if err != nil || string(got) != tc.want {
				t.Fatalf("Canonicalize = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestRefused(t *testing.T) {
	cases := map[string]string{
		"fraction":             `[1.5]`,
		"integral float":       `[1.0]`,
		"exponent":             `[1e3]`,
		"2^53":                 `[9007199254740992]`,
		"-1":                   `[-1]`,
		"-(2^53-1)":            `[-9007199254740991]`,
		"-2^53":                `[-9007199254740992]`,
		"negative zero":        `[-0]`,
		"leading zero":         `[01]`,
		"byte order mark":      "\uFEFF{}",
		"trailing data":        `{} {}`,
		"invalid UTF-8":        "\"\xff\"",
		"lone high surrogate":  `"\ud800"`,
		"lone low surrogate":   `"\udc00"`,
		"nested duplicate key": `{"x":{"a":1,"a":2}}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			requireNoCanonicalForm(t, []byte(raw))
		})
	}
}

func requireNoCanonicalForm(t *testing.T, raw []byte) {
	t.Helper()
	if _, err := Canonicalize(raw); err == nil {
		t.Fatal("Canonicalize accepted the text")
	}
	if err := RequireCanonical(raw); err == nil || errors.Is(err, ErrNotCanonical) {
		t.Fatalf("RequireCanonical = %v, want a parse error", err)
	}
}

func TestMarshal(t *testing.T) {
	got, err := Marshal(struct {
		Z string  `json:"z"`
		A int     `json:"a"`
		F float64 `json:"f"`
	}{
		Z: "<&>\uFFFD",
		A: 1,
		F: 2,
	})
	if err != nil || !bytes.Equal(got, []byte(`{"a":1,"f":2,"z":"<&>`+"\uFFFD"+`"}`)) {
		t.Fatalf("Marshal = %q, %v", got, err)
	}
	if _, err := Marshal(0.5); err == nil {
		t.Fatal("Marshal accepted a fraction")
	}
	if _, err := Marshal(map[string]int64{"seq": -5}); err == nil {
		t.Fatal("Marshal accepted a negative integer")
	}
	if _, err := Marshal(map[string]string{"k": "x\xff"}); err == nil {
		t.Fatal("Marshal accepted a value that is not valid UTF-8")
	}
	if _, err := Marshal(map[string]string{"x\xff": "v"}); err == nil {
		t.Fatal("Marshal accepted a key that is not valid UTF-8")
	}
}
