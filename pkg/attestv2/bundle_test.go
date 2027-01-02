package attestv2_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/attestv2"
)

const (
	pqShape  = "pq-shape"
	pqRouter = "pq-router-key-shape"
)

// acceptedHere lists cases the schema refuses only through a check DecodeBundle leaves to the caller.
var acceptedHere = map[string]bool{"ta-allowlist-event": true}

func TestBundleSchemaVectors(t *testing.T) {
	for _, c := range vectorsOfSchema(t, "attest.schema.json", 13) {
		t.Run(c.Name, func(t *testing.T) {
			want := expectedBool(t, c) || acceptedHere[c.Name]
			b, err := attestv2.DecodeBundle(c.Input)
			if (err == nil) != want {
				t.Fatalf("accepted = %v, want %v", err == nil, want)
			}
			if err == nil {
				requireBundleRoundTrip(t, b)
			}
		})
	}
}

// requireBundleRoundTrip checks that json.Marshal is the encoder of a decoded bundle.
func requireBundleRoundTrip(t *testing.T, b attestv2.Bundle) {
	t.Helper()
	again, err := attestv2.DecodeBundle(marshal(t, b))
	if err != nil || !reflect.DeepEqual(again, b) {
		t.Fatalf("encoded bundle does not decode to the same value: %v", err)
	}
}

func TestBundleSizeCap(t *testing.T) {
	requireSizeCap(t, attestv2.MaxBundleSize, func(raw []byte) error {
		_, err := attestv2.DecodeBundle(raw)
		return err
	})
}

func TestDecodeBundleAccepts(t *testing.T) {
	for _, tt := range []bundleEdit{
		{"lb ta", lbTDX, "binding.front_door_mode", "ta"},
		{"lb acme", lbTDX, "binding.front_door_mode", "acme"},
		{"pq ta", pqShape, "binding.front_door_mode", "ta"},
		{"pq acme", pqShape, "binding.front_door_mode", "acme"},
		{"pq webpki", pqShape, "binding.front_door_mode", "webpki"},
		{"head seq 2^53-1", lbTDX, "cluster.ta_evidence.head.seq", 1<<53 - 1},
		{"issued_at 2^53-1", lbTDX, "cluster.ta_evidence.issued_at", 1<<53 - 1},
		{"session idle ttl 1", pqShape, "binding.session_idle_ttl_sec", 1},
		{"session idle ttl 2^53-1", pqShape, "binding.session_idle_ttl_sec", 1<<53 - 1},
		{"session max age 1", pqShape, "binding.session_max_age_sec", 1},
		{"session max age 2^53-1", pqShape, "binding.session_max_age_sec", 1<<53 - 1},
		{"router rtlog without events", lbTDX, "router.rtlog.events", []any{}},
		{"two public log entries", lbTDX, "cluster.public_log.entries", func(doc map[string]any) any {
			entry := lookup(doc, "cluster.public_log.entries.0")
			return []any{entry, entry}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, err := attestv2.DecodeBundle(marshal(t, editShape(t, tt)))
			if err != nil {
				t.Fatal(err)
			}
			requireBundleRoundTrip(t, b)
		})
	}
}

func TestDecodeBundleAcceptsUnescapedText(t *testing.T) {
	for _, tt := range []bundleEdit{
		{"router rtlog", lbTDX, "router.rtlog.events.0.value", "<>&\u2028\u2029"},
		{"collateral url", lbTDX, "router.attestation.collateral.0.url", "https://vendor.example.org/<>&"},
		{"router key id", pqRouter, "binding.router_key.key_id", "<>&\u2028\u2029"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := attestv2.DecodeBundle(unescaped(marshal(t, editShape(t, tt)))); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// unescaped undoes the escapes json.Marshal writes for <, >, & and the line and paragraph separators.
func unescaped(raw []byte) []byte {
	return []byte(strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&", `\u2028`, "\u2028", `\u2029`, "\u2029").Replace(string(raw)))
}

func TestDecodeBundleRefuses(t *testing.T) {
	for _, tt := range []bundleEdit{
		{"schema v1", lbTDX, "schema", "c8s/attest/v1"},
		{"lb front door webpki", lbTDX, "binding.front_door_mode", "webpki"},
		{"pq front door unknown", pqShape, "binding.front_door_mode", "tls"},
		{"absent head seq", lbTDX, "cluster.ta_evidence.head.seq", absent},
		{"7-byte signature", lbTDX, "router.identity_proof.signature", strings.Repeat("A", 10)},
		{"105-byte signature", lbTDX, "router.identity_proof.signature", strings.Repeat("A", 140)},
		{"identity proof alg", lbTDX, "router.identity_proof.alg", "ecdsa-sha256"},
		{"mesh leaf not a certificate", lbTDX, "router.mesh_leaf_pem", "x"},
		{"mesh ca not a certificate", lbTDX, "cluster.ta_evidence.mesh_ca_pem", "x"},
		{"router rtlog array", lbTDX, "router.rtlog", []any{}},
		{"ta rtlog array", lbTDX, "cluster.ta_evidence.rtlog", []any{}},
		{"empty cluster id", lbTDX, "cluster.ta_evidence.cluster_id", ""},
		{"66-character genesis", lbTDX, "cluster.ta_evidence.genesis", strings.Repeat("a", 66)},
		{"head seq 2^53", lbTDX, "cluster.ta_evidence.head.seq", 1 << 53},
		{"issued_at 2^53", lbTDX, "cluster.ta_evidence.issued_at", 1 << 53},
		{"no public log entries", lbTDX, "cluster.public_log.entries", []any{}},
		{"null public log entry", lbTDX, "cluster.public_log.entries", []any{nil}},
		{"rtlog schema v2", lbTDX, "router.rtlog.schema", "confos-rtlog/v2"},
		{"unknown rtlog field", lbTDX, "router.rtlog.note", "x"},
		{"null rtlog events", lbTDX, "router.rtlog.events", nil},
		{"unknown rtlog event field", lbTDX, "router.rtlog.events.0.note", "x"},
		{"absent rtlog event value", lbTDX, "router.rtlog.events.0.value", absent},
		{"NUL in rtlog event kind", lbTDX, "router.rtlog.events.0.kind", "rootfs\x00"},
		{"number as rtlog event value", lbTDX, "router.rtlog.events.0.value", 1},
		{"NUL in ta rtlog event value", lbTDX, "cluster.ta_evidence.rtlog.events.1.value", "\x00"},
		{"ta rtlog schema v2", lbTDX, "cluster.ta_evidence.rtlog.schema", "confos-rtlog/v2"},
		{"unknown public log entry field", lbTDX, "cluster.public_log.entries.0.note", "x"},
		{"absent public log entry signature", lbTDX, "cluster.public_log.entries.0.sig_b64", absent},
		{"empty public log entry body", lbTDX, "cluster.public_log.entries.0.body_b64", ""},
		{"non-canonical public log entry signature", lbTDX, "cluster.public_log.entries.0.sig_b64", "AB=="},
		{"line break in public log entry body", lbTDX, "cluster.public_log.entries.0.body_b64", "AAAA\nAAAA"},
		{"second public log entry without signature", lbTDX, "cluster.public_log.entries", func(doc map[string]any) any {
			entry := lookup(doc, "cluster.public_log.entries.0").(map[string]any)
			return []any{entry, map[string]any{"body_b64": entry["body_b64"]}}
		}},
		{"zero session idle ttl", pqShape, "binding.session_idle_ttl_sec", 0},
		{"session idle ttl 2^53", pqShape, "binding.session_idle_ttl_sec", 1 << 53},
		{"zero session max age", pqShape, "binding.session_max_age_sec", 0},
		{"session max age 2^53", pqShape, "binding.session_max_age_sec", 1 << 53},
		{"empty router key id", pqRouter, "binding.router_key.key_id", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := attestv2.DecodeBundle(marshal(t, editShape(t, tt))); err == nil {
				t.Fatal("edited bundle accepted")
			}
		})
	}
}

func TestDecodeBundleRefusesAmbiguousText(t *testing.T) {
	shape := string(proofSchemaInput(t, lbTDX))
	nonce := shapeDoc(t, lbTDX)["nonce"].(string)
	for name, raw := range map[string]string{
		"duplicate key":     `{"nonce":"` + nonce + `",` + shape[1:],
		"case-variant key":  strings.Replace(shape, `"nonce"`, `"Nonce"`, 1),
		"trailing document": shape + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := attestv2.DecodeBundle([]byte(raw)); err == nil {
				t.Fatal("bundle accepted")
			}
		})
	}
}

func TestBindingRefusesAbsentFields(t *testing.T) {
	for shape, field := range map[string]string{lbTDX: "serving_leaf_sha256", pqShape: "session_id"} {
		t.Run(field, func(t *testing.T) {
			binding := shapeDoc(t, shape)["binding"].(map[string]any)
			var b attestv2.Binding
			if err := json.Unmarshal(marshal(t, binding), &b); err != nil {
				t.Fatalf("complete binding refused: %v", err)
			}
			delete(binding, field)
			if err := json.Unmarshal(marshal(t, binding), &b); err == nil {
				t.Fatal("binding with an absent field accepted")
			}
		})
	}
}
