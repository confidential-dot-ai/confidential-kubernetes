package jcs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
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

func TestCanonicalize(t *testing.T) {
	cases := map[string]struct {
		raw  string
		want string
	}{
		"largest safe integers": {
			raw:  `[9007199254740991,-9007199254740991,0]`,
			want: `[9007199254740991,-9007199254740991,0]`,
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
	if _, err := Marshal(map[string]string{"k": "x\xff"}); err == nil {
		t.Fatal("Marshal accepted a value that is not valid UTF-8")
	}
	if _, err := Marshal(map[string]string{"x\xff": "v"}); err == nil {
		t.Fatal("Marshal accepted a key that is not valid UTF-8")
	}
}
