package attestv2_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/attestv2"
)

const (
	lbTDX   = "lb-tdx-carry-shape"
	lbSNPTA = "lb-snp-ta-shape"
)

// absent makes a bundleEdit delete its field.
var absent = new(struct{})

// bundleEdit sets the value at a dotted path of a bundle shape; a func value is computed from the shape.
type bundleEdit struct {
	name, shape, path string
	value             any
}

func TestAttestationAccepts(t *testing.T) {
	for _, tt := range []bundleEdit{
		{"tdx", lbTDX, "router.attestation.platform", "tdx"},
		{"snp", lbSNPTA, "cluster.ta_evidence.attestation.platform", "snp"},
		{"64 tdx collateral pieces", lbTDX, "router.attestation.collateral", tdxPieces(64)},
		{"two-certificate issuer chain", lbTDX, "router.attestation.collateral.0.issuer_chain", doubledChain("\n")},
		{"CRLF issuer chain", lbTDX, "router.attestation.collateral.0.issuer_chain", doubledChain("\r\n")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var a attestv2.Attestation
			if err := json.Unmarshal(editedAttestation(t, tt), &a); err != nil {
				t.Fatal(err)
			}
			requireRoundTrip(t, a)
		})
	}
}

func TestAttestationRefuses(t *testing.T) {
	const tdx, snp = "router.attestation.", "cluster.ta_evidence.attestation."
	for _, tt := range []bundleEdit{
		{"unknown platform", lbTDX, tdx + "platform", "sev"},
		{"snp tag on a tdx body", lbTDX, tdx + "platform", "snp"},
		{"unknown evidence field", lbTDX, tdx + "evidence.report", "AQ=="},
		{"absent tdx evidence", lbTDX, tdx + "evidence", absent},
		{"empty quote", lbTDX, tdx + "evidence.quote", ""},
		{"three tdx collateral pieces", lbTDX, tdx + "collateral", tdxPieces(3)},
		{"65 tdx collateral pieces", lbTDX, tdx + "collateral", tdxPieces(65)},
		{"repeated collateral url", lbTDX, tdx + "collateral.1.url", "https://vendor.example.org/tcb_info"},
		{"http collateral url", lbTDX, tdx + "collateral.0.url", "http://vendor.example.org/tcb_info"},
		{"empty issuer chain", lbTDX, tdx + "collateral.1.issuer_chain", ""},
		{"issuer chain not PEM", lbTDX, tdx + "collateral.0.issuer_chain", "x"},
		{"backslash in url path", lbTDX, tdx + "collateral.0.url", `https://vendor.example.org/a\b`},
		{"vertical tab in url path", lbTDX, tdx + "collateral.0.url", "https://vendor.example.org/a\vb"},
		{"no-break space in url path", lbTDX, tdx + "collateral.0.url", "https://vendor.example.org/a\u00a0b"},
		{"BOM in url path", lbTDX, tdx + "collateral.0.url", "https://vendor.example.org/a\ufeffb"},
		{"space in url host", lbTDX, tdx + "collateral.0.url", "https://vendor .example.org/tcb_info"},
		{"userinfo in url", lbTDX, tdx + "collateral.0.url", "https://user@vendor.example.org/tcb_info"},
		{"six-digit url port", lbTDX, tdx + "collateral.0.url", "https://vendor.example.org:123456/tcb_info"},
		{"text after the issuer chain", lbTDX, tdx + "collateral.0.issuer_chain", func(doc map[string]any) any {
			return lookup(doc, tdx+"collateral.0.issuer_chain").(string) + "\nx"
		}},
		{"no snp collateral", lbSNPTA, snp + "collateral", []any{}},
		{"1183-byte snp report", lbSNPTA, snp + "evidence.attestation_report", strings.Repeat("A", 1576) + "AA=="},
		{"1185-byte snp report", lbSNPTA, snp + "evidence.attestation_report", strings.Repeat("A", 1580)},
		{"partial snp event record", lbSNPTA, snp + "evidence.event_log", strings.Repeat("A", 64) + "AAA="},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var a attestv2.Attestation
			if err := json.Unmarshal(editedAttestation(t, tt), &a); err == nil {
				t.Fatal("edited attestation accepted")
			}
		})
	}
}

// editedAttestation returns the attestation that holds the edited path.
func editedAttestation(t *testing.T, tt bundleEdit) []byte {
	t.Helper()
	root := tt.path[:strings.Index(tt.path, "attestation")+len("attestation")]
	return marshal(t, lookup(editShape(t, tt), root))
}

// requireRoundTrip checks that json.Marshal is the encoder of a decoded attestation.
func requireRoundTrip(t *testing.T, a attestv2.Attestation) {
	t.Helper()
	var again attestv2.Attestation
	if err := json.Unmarshal(marshal(t, a), &again); err != nil || !reflect.DeepEqual(again, a) {
		t.Fatalf("encoded attestation does not decode to the same value: %v", err)
	}
}

func editShape(t *testing.T, tt bundleEdit) map[string]any {
	t.Helper()
	doc := shapeDoc(t, tt.shape)
	keys := strings.Split(tt.path, ".")
	parent := lookup(doc, strings.Join(keys[:len(keys)-1], ".")).(map[string]any)
	value := tt.value
	if compute, ok := value.(func(map[string]any) any); ok {
		value = compute(doc)
	}
	if value == any(absent) {
		delete(parent, keys[len(keys)-1])
	} else {
		parent[keys[len(keys)-1]] = value
	}
	return doc
}

// tdxPieces returns n router collateral pieces with distinct URLs.
func tdxPieces(n int) func(map[string]any) any {
	return func(doc map[string]any) any {
		first := lookup(doc, "router.attestation.collateral.0").(map[string]any)
		pieces := make([]any, n)
		for i := range pieces {
			pieces[i] = map[string]any{"url": fmt.Sprintf("%s/%d", first["url"], i), "body": first["body"]}
		}
		return pieces
	}
}

// doubledChain repeats the first router issuer chain, joined and split into lines by newline.
func doubledChain(newline string) func(map[string]any) any {
	return func(doc map[string]any) any {
		chain := lookup(doc, "router.attestation.collateral.0.issuer_chain").(string)
		chain = strings.TrimSuffix(chain, "\n") + "\n" + chain
		return strings.ReplaceAll(chain, "\n", newline)
	}
}

func shapeDoc(t *testing.T, shape string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(proofSchemaInput(t, shape), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// lookup follows a dotted path of object keys and list indexes; "" is node itself.
func lookup(node any, path string) any {
	if path == "" {
		return node
	}
	for _, key := range strings.Split(path, ".") {
		if list, ok := node.([]any); ok {
			i, _ := strconv.Atoi(key)
			node = list[i]
		} else {
			node = node.(map[string]any)[key]
		}
	}
	return node
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
