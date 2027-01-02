package cdschain

import (
	"bytes"
	"crypto/ecdsa"
	"maps"
	"math"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

const (
	privateEntrySchemaVectorCount = 24
	plantedInput                  = "planted-input"
)

// signAs signs body as an entry of side and returns what VerifySignature makes of it.
func signAs(t *testing.T, side Side, body []byte) (SignedBody, error) {
	t.Helper()
	key := p256Key(t)
	return signedEnvelope(t, side, key, body).VerifySignature(side, []*ecdsa.PublicKey{&key.PublicKey})
}

// verifiedPrivateBody signs fields as a private entry body and requires it to pass the envelope checks.
func verifiedPrivateBody(t *testing.T, fields map[string]any) SignedBody {
	t.Helper()
	body, err := jcs.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signAs(t, Private, body)
	if err != nil {
		t.Fatalf("body did not pass the envelope checks: %v", err)
	}
	return signed
}

// privateBodyFields is a private entry body at seq 1 with the given type and payload.
func privateBodyFields(entryType string, payload any) map[string]any {
	return map[string]any{
		"v":       2,
		"cluster": "cluster-a",
		"genesis": strings.Repeat("11", 32),
		"public_head": map[string]any{
			"seq":  7,
			"hash": strings.Repeat("22", 32),
		},
		"seq":     1,
		"prev":    strings.Repeat("33", 32),
		"type":    entryType,
		"payload": payload,
	}
}

func with(fields map[string]any, key string, value any) map[string]any {
	fields = maps.Clone(fields)
	fields[key] = value
	return fields
}

func without(fields map[string]any, key string) map[string]any {
	fields = maps.Clone(fields)
	delete(fields, key)
	return fields
}

func memberPayload(slot uint32, keyPEM string) map[string]any {
	return map[string]any{
		"slot":       slot,
		"pubkey_pem": keyPEM,
	}
}

func publicKeyPEM(t *testing.T, key *ecdsa.PublicKey) string {
	t.Helper()
	text, err := PublicKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func TestPrivateEntrySchemaVectors(t *testing.T) {
	var count int
	for _, tc := range readSpecVectors[schemaVector](t, "chains-schemas.json", chainSchemaVectorsSHA256) {
		if tc.Schema != "private-entry.schema.json" {
			continue
		}
		count++
		t.Run(tc.Name, func(t *testing.T) {
			if accepted := parsesAs(t, Private, tc.Input); accepted != tc.Expected {
				t.Fatalf("private entry accepted = %t, want %t", accepted, tc.Expected)
			}
			if parsesAs(t, Public, tc.Input) {
				t.Fatal("ParsePrivateEntry accepted a body that verified as a public chain entry")
			}
		})
	}
	if count != privateEntrySchemaVectorCount {
		t.Fatalf("got %d private entry vectors, want %d", count, privateEntrySchemaVectorCount)
	}
}

// parsesAs reports whether input canonicalizes, verifies as an entry of side and parses as a private entry.
func parsesAs(t *testing.T, side Side, input []byte) bool {
	t.Helper()
	body, err := jcs.Canonicalize(input)
	if err == nil {
		var signed SignedBody
		if signed, err = signAs(t, side, body); err == nil {
			_, err = ParsePrivateEntry(signed)
		}
	}
	return err == nil
}

func TestParsePrivateEntryReadsFields(t *testing.T) {
	keyPEM := publicKeyPEM(t, &p256Key(t).PublicKey)
	entry, err := ParsePrivateEntry(verifiedPrivateBody(t, privateBodyFields("member", memberPayload(math.MaxUint32, keyPEM))))
	if err != nil {
		t.Fatal(err)
	}
	if entry.Cluster != "cluster-a" || entry.Genesis.String() != strings.Repeat("11", 32) || entry.Seq != 1 || entry.Prev.String() != strings.Repeat("33", 32) {
		t.Fatal("entry header differs from the body")
	}
	if entry.PublicHead.Seq != 7 || entry.PublicHead.Hash.String() != strings.Repeat("22", 32) {
		t.Fatal("public_head differs from the body")
	}
	if entry.Payload != (MemberAssignment{Slot: math.MaxUint32, PubkeyPEM: keyPEM}) {
		t.Fatal("member payload differs from the body")
	}
}

func TestParsePrivateEntryReadsSecretAndInfra(t *testing.T) {
	sealed := strings.Repeat("44", 32)
	digest, err := ParsePrivateEntry(verifiedPrivateBody(t, privateBodyFields("secret", map[string]any{"path": "db/password", "sealed_sha256": sealed})))
	record, _ := digest.Payload.(SecretRecord)
	if err != nil || record.Path != "db/password" || record.Sealed == nil || record.Sealed.String() != sealed {
		t.Fatalf("secret with a sealed digest: %v", err)
	}
	tombstone, err := ParsePrivateEntry(verifiedPrivateBody(t, privateBodyFields("secret", map[string]any{"path": "db/password", "sealed_sha256": nil})))
	if err != nil || tombstone.Payload != (SecretRecord{Path: "db/password"}) {
		t.Fatalf("secret with a null sealed_sha256: %v", err)
	}
	infra, err := ParsePrivateEntry(verifiedPrivateBody(t, privateBodyFields("infra", map[string]any{"revision": 1})))
	if document, _ := infra.Payload.(InfraDocument); err != nil || string(document) != `{"revision":1}` {
		t.Fatalf("infra payload: %v", err)
	}
}

func TestParsePrivateEntryRefuses(t *testing.T) {
	keyPEM := publicKeyPEM(t, &p256Key(t).PublicKey)
	member := privateBodyFields("member", memberPayload(0, keyPEM))
	cases := map[string]map[string]any{
		"seq absent, prev of seq 0":   without(with(member, "prev", entryZeroPrev), "seq"),
		"seq null, prev of seq 0":     with(with(member, "prev", entryZeroPrev), "seq", nil),
		"prev absent at seq 1":        without(member, "prev"),
		"prev uppercase":              with(member, "prev", strings.Repeat("AB", 32)),
		"genesis tagged":              with(member, "genesis", "sha256:"+strings.Repeat("11", 32)),
		"unknown member":              with(member, "note", "x"),
		"empty cluster":               with(member, "cluster", ""),
		"public_head null":            with(member, "public_head", nil),
		"member payload null":         privateBodyFields("member", nil),
		"secret payload null":         privateBodyFields("secret", nil),
		"infra payload null":          privateBodyFields("infra", nil),
		"public type":                 privateBodyFields("accepted_ta", map[string]any{}),
		"unknown type":                privateBodyFields("Member", memberPayload(0, keyPEM)),
		"member payload extra":        privateBodyFields("member", with(memberPayload(0, keyPEM), "x", 1)),
		"member key after text":       privateBodyFields("member", memberPayload(0, "key\n"+keyPEM)),
		"member key twice":            privateBodyFields("member", memberPayload(0, keyPEM+keyPEM)),
		"secret sealed_sha256 absent": privateBodyFields("secret", map[string]any{"path": "db/password"}),
		"secret tagged digest":        privateBodyFields("secret", map[string]any{"path": "db/password", "sealed_sha256": "sha256:" + strings.Repeat("44", 32)}),
		"secret empty path":           privateBodyFields("secret", map[string]any{"path": "", "sealed_sha256": nil}),
		"infra array":                 privateBodyFields("infra", []any{}),
	}
	for name, fields := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePrivateEntry(verifiedPrivateBody(t, fields)); err == nil {
				t.Fatal("ParsePrivateEntry accepted the body")
			}
		})
	}
}

// The slot is edited in the bytes so no encoder sees a negative integer.
func TestNegativeMemberSlotIsRefused(t *testing.T) {
	body, err := jcs.Marshal(privateBodyFields("member", memberPayload(0, publicKeyPEM(t, &p256Key(t).PublicKey))))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(body, []byte(`"slot":0`)) != 1 {
		t.Fatal("body does not hold exactly one slot of 0")
	}
	signed, err := signAs(t, Private, bytes.Replace(body, []byte(`"slot":0`), []byte(`"slot":-1`), 1))
	if err == nil {
		_, err = ParsePrivateEntry(signed)
	}
	if err == nil {
		t.Fatal("a member entry with slot -1 verified and parsed")
	}
}

func TestParsePrivateEntryErrorsQuoteNoInput(t *testing.T) {
	for name, fields := range map[string]map[string]any{
		"type":          privateBodyFields(plantedInput, map[string]any{}),
		"pubkey_pem":    privateBodyFields("member", memberPayload(0, plantedInput)),
		"sealed_sha256": privateBodyFields("secret", map[string]any{"path": "db/password", "sealed_sha256": plantedInput}),
		"infra payload": privateBodyFields("infra", plantedInput),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParsePrivateEntry(verifiedPrivateBody(t, fields))
			if err == nil || strings.Contains(err.Error(), plantedInput) {
				t.Fatalf("ParsePrivateEntry = %v, want an error that does not quote the input", err)
			}
		})
	}
}
