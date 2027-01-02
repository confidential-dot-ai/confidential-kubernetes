package cdschain

import (
	"crypto/ecdsa"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// inputCanary marks test input that an error must not repeat.
const inputCanary = "input-canary"

var (
	operatorKeyPEM = pemWithBody("b3BlcmF0b3I=")
	rotatedKeyPEM  = pemWithBody("cm90YXRlZA==")
	prevHash       = strings.Repeat("1", 64)
)

type object = map[string]any

func TestParsePublicEntryAccepts(t *testing.T) {
	b := publicBodies()
	b["crlf operator key"] = edit(b["operator_keys"], func(o object) { payloadOf(o)["keys"] = []any{strings.ReplaceAll(operatorKeyPEM, "\n", "\r\n")} })
	for name, body := range b {
		if _, err := parsePublicObject(t, body()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestParsePublicEntryKeepsValues(t *testing.T) {
	b := publicBodies()
	rotationEntry := mustParsePublic(t, b["operator_keys"])
	if rotationEntry.Cluster != inputCanary || rotationEntry.Seq != 1 || rotationEntry.Prev.String() != prevHash ||
		!slices.Equal(rotationEntry.Payload.(OperatorKeyRotation).Keys, []string{rotatedKeyPEM, operatorKeyPEM}) {
		t.Fatal("operator key rotation differs from its body")
	}
}

func TestParsePublicEntryRefuses(t *testing.T) {
	b := publicBodies()
	rotationBody := b["operator_keys"]
	cases := map[string]func() object{
		"rotation at seq 0":           edit(rotationBody, func(o object) { o["seq"], o["prev"] = 0, entryZeroPrev }),
		"private member type":         edit(rotationBody, func(o object) { o["type"] = "member" }),
		"private secret type":         edit(rotationBody, func(o object) { o["type"] = "secret" }),
		"private infra type":          edit(rotationBody, func(o object) { o["type"] = "infra" }),
		"unknown entry type":          edit(rotationBody, func(o object) { o["type"] = inputCanary }),
		"absent prev at seq 1":        edit(rotationBody, func(o object) { delete(o, "prev") }),
		"empty cluster":               edit(rotationBody, func(o object) { o["cluster"] = "" }),
		"unknown body field":          edit(rotationBody, func(o object) { o[inputCanary] = 1 }),
		"unknown payload field":       edit(rotationBody, func(o object) { payloadOf(o)[inputCanary] = 1 }),
		"null payload":                edit(rotationBody, func(o object) { o["payload"] = nil }),
		"operator key not PEM":        edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{inputCanary} }),
		"undecodable operator key":    edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{pemWithBody("A")} }),
		"text before operator key":    edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{inputCanary + "\n" + operatorKeyPEM} }),
		"PEM header in operator key":  edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{pemWithBody("Proc-Type: 4,ENCRYPTED\n\nb3BlcmF0b3I=")} }),
		"space in operator key":       edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{pemWithBody("b3Bl cmF0b3I=")} }),
		"blank line in operator key":  edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{pemWithBody("b3Bl\n\ncmF0b3I=")} }),
		"invalid second operator key": edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{operatorKeyPEM, inputCanary} }),
		"duplicate operator key":      edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{operatorKeyPEM, operatorKeyPEM} }),
		"no operator keys":            edit(rotationBody, func(o object) { payloadOf(o)["keys"] = []any{} }),
		"null keys":                   edit(rotationBody, func(o object) { payloadOf(o)["keys"] = nil }),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parsePublicObject(t, body()); err == nil || strings.Contains(err.Error(), inputCanary) {
				t.Fatalf("got %v, want an error that quotes no input", err)
			}
		})
	}
}

func TestParsePublicEntryRefusesPrivateSignature(t *testing.T) {
	raw, err := jcs.Marshal(publicBodies()["operator_keys"]())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signAndVerify(t, Private, raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicEntry(signed); err == nil {
		t.Fatal("ParsePublicEntry accepted a body that verified as a private chain entry")
	}
}

// publicBodies returns a builder of a valid body of each public entry type.
func publicBodies() map[string]func() object {
	return map[string]func() object{
		"operator_keys": func() object {
			return publicEntryBody(1, prevHash, "operator_keys", object{"keys": []any{rotatedKeyPEM, operatorKeyPEM}})
		},
	}
}

func publicEntryBody(seq int, prev, entryType string, payload object) object {
	return object{
		"v":       2,
		"cluster": inputCanary,
		"seq":     seq,
		"prev":    prev,
		"type":    entryType,
		"payload": payload,
	}
}

// edit returns a builder of body with change applied.
func edit(body func() object, change func(object)) func() object {
	return func() object {
		o := body()
		change(o)
		return o
	}
}

func pemWithBody(body string) string {
	return "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n"
}

func payloadOf(body object) object { return body["payload"].(object) }

// parsePublicObject signs body as a public entry, verifies it and parses it.
func parsePublicObject(t *testing.T, body object) (PublicEntry, error) {
	t.Helper()
	raw, err := jcs.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signAndVerify(t, Public, raw)
	if err != nil {
		t.Fatal(err)
	}
	return ParsePublicEntry(signed)
}

func mustParsePublic(t *testing.T, body func() object) PublicEntry {
	t.Helper()
	entry, err := parsePublicObject(t, body())
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

func signAndVerify(t *testing.T, side Side, raw []byte) (SignedBody, error) {
	t.Helper()
	key := p256Key(t)
	entry, err := SignEnvelope(side, key, raw)
	if err != nil {
		return SignedBody{}, err
	}
	return entry.VerifySignature(side, []*ecdsa.PublicKey{&key.PublicKey})
}
