package armtls

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Bump: re-copy test-vectors/transcripts.json from the spec repo at a new commit, then update specCommit and specVectorsSHA256.
const (
	specCommit        = "0c56475593261e5c5c97decb8aa2ac47d0c2f415"
	specVectorsSHA256 = "9adc6b09a5b82609a1fad53b5d1838eb053f14d571efb258f245c0f7ae50f67a"
)

const wantMatchedWorkloadRoleCases = 2

// goldenMatchedWorkloadV2DER is {2, "api", "router", 0x11*32}, encoded by hand.
const goldenMatchedWorkloadV2DER = "3032" + "020102" + "1603617069" + "1606726f75746572" +
	"0420" + "1111111111111111111111111111111111111111111111111111111111111111"

// Offsets of the name and role string tags in goldenMatchedWorkloadV2DER.
const (
	goldenNameTagOffset = 5
	goldenRoleTagOffset = 10
)

type matchedWorkloadRoleCase struct {
	Name  string `json:"name"`
	Input struct {
		Step string `json:"step"`
		Role string `json:"role"`
	} `json:"input"`
	Expected json.RawMessage `json:"expected"`
}

func testMatchedWorkloadV2() MatchedWorkloadV2 {
	var digest [allowlistDigestSize]byte
	copy(digest[:], bytes.Repeat([]byte{0x11}, allowlistDigestSize))
	return MatchedWorkloadV2{
		Name:            "api",
		Role:            "router",
		AllowlistDigest: digest,
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMatchedWorkloadV2_RoleVectors(t *testing.T) {
	t.Parallel()
	for _, c := range matchedWorkloadRoleCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			m := testMatchedWorkloadV2()
			m.Role = c.Input.Role
			ext, err := MarshalMatchedWorkloadV2Extension(m)
			if err != nil {
				t.Fatal(err)
			}
			got, err := MatchedWorkloadV2FromCert(selfSignedWithExts(t, ext))
			if err != nil || got == nil || *got != m {
				t.Fatalf("got = %+v, err = %v, want %+v", got, err, m)
			}
			var want bool
			if err := json.Unmarshal(c.Expected, &want); err != nil {
				t.Fatal("expected is not a boolean")
			}
			if got.IsRouter() != want {
				t.Fatalf("IsRouter() = %v, want %v", got.IsRouter(), want)
			}
		})
	}
}

func matchedWorkloadRoleCases(t *testing.T) []matchedWorkloadRoleCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "transcripts.json"))
	if err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(data); hex.EncodeToString(digest[:]) != specVectorsSHA256 {
		t.Fatalf("testdata/transcripts.json is not the copy from spec commit %s", specCommit)
	}
	var vectors struct {
		Cases []matchedWorkloadRoleCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal("testdata/transcripts.json does not decode")
	}
	var cases []matchedWorkloadRoleCase
	for _, c := range vectors.Cases {
		if c.Input.Step == "matched_workload_role" {
			cases = append(cases, c)
		}
	}
	if len(cases) != wantMatchedWorkloadRoleCases {
		t.Fatalf("step matched_workload_role has %d cases, want %d", len(cases), wantMatchedWorkloadRoleCases)
	}
	return cases
}

func TestMatchedWorkloadV2_GoldenVector(t *testing.T) {
	t.Parallel()
	ext, err := MarshalMatchedWorkloadV2Extension(testMatchedWorkloadV2())
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(ext.Value); got != goldenMatchedWorkloadV2DER {
		t.Fatalf("DER = %s, want %s", got, goldenMatchedWorkloadV2DER)
	}
	if ext.Critical || !ext.Id.Equal(OIDMatchedWorkload) {
		t.Fatalf("extension = %v critical %v, want non-critical %v", ext.Id, ext.Critical, OIDMatchedWorkload)
	}
	m, err := UnmarshalMatchedWorkloadV2(mustHex(t, goldenMatchedWorkloadV2DER))
	if err != nil {
		t.Fatal(err)
	}
	if *m != testMatchedWorkloadV2() {
		t.Fatalf("round trip = %+v", m)
	}
}

func TestMatchedWorkloadV2_IsRouterIsExact(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"Router", "ROUTER", "routers", "router-"} {
		t.Run(role, func(t *testing.T) {
			m := testMatchedWorkloadV2()
			m.Role = role
			ext, err := MarshalMatchedWorkloadV2Extension(m)
			if err != nil {
				t.Fatal(err)
			}
			got, err := UnmarshalMatchedWorkloadV2(ext.Value)
			if err != nil {
				t.Fatal(err)
			}
			if got.IsRouter() {
				t.Fatalf("role %q is the router", role)
			}
		})
	}
}

func TestMatchedWorkloadV2_MarshalRejectsInvalid(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*MatchedWorkloadV2){
		"empty name":         func(m *MatchedWorkloadV2) { m.Name = "" },
		"name over 63 bytes": func(m *MatchedWorkloadV2) { m.Name = strings.Repeat("a", 64) },
		"name with slash":    func(m *MatchedWorkloadV2) { m.Name = "a/b" },
		"empty role":         func(m *MatchedWorkloadV2) { m.Role = "" },
		"role with space":    func(m *MatchedWorkloadV2) { m.Role = "rou ter" },
		"role non-ASCII":     func(m *MatchedWorkloadV2) { m.Role = "routér" },
	} {
		t.Run(name, func(t *testing.T) {
			m := testMatchedWorkloadV2()
			mutate(&m)
			if _, err := MarshalMatchedWorkloadV2Extension(m); err == nil {
				t.Fatal("marshal accepted an invalid value")
			}
		})
	}
}

func TestMatchedWorkloadV2_UnmarshalRejectsBoundaries(t *testing.T) {
	t.Parallel()
	golden := mustHex(t, goldenMatchedWorkloadV2DER)
	for name, der := range map[string][]byte{
		"empty":              {},
		"not a sequence":     {0x02, 0x01, 0x02},
		"truncated":          golden[:len(golden)-1],
		"trailing bytes":     append(append([]byte(nil), golden...), 0x00),
		"non-minimal length": append([]byte{0x30, 0x81, golden[1]}, golden[2:]...),
		"extra field":        append(append([]byte{0x30, golden[1] + 3}, golden[2:]...), 0x02, 0x01, 0x05),
		"wrong name tag":     withUTF8StringTagAt(golden, goldenNameTagOffset),
		"wrong role tag":     withUTF8StringTagAt(golden, goldenRoleTagOffset),
		// Version 1 has the same SEQUENCE shape: only the version check refuses it.
		"version 1":        mustHex(t, goldenMatchedWorkloadDER),
		"version 0":        encodeV2(t, func(raw *matchedWorkloadV2ASN1) { raw.Version = 0 }),
		"negative version": encodeV2(t, func(raw *matchedWorkloadV2ASN1) { raw.Version = -2 }),
		"version 3":        encodeV2(t, func(raw *matchedWorkloadV2ASN1) { raw.Version = 3 }),
		"digest 31 bytes":  encodeV2(t, func(raw *matchedWorkloadV2ASN1) { raw.AllowlistDigest = raw.AllowlistDigest[:31] }),
		"digest 33 bytes":  encodeV2(t, func(raw *matchedWorkloadV2ASN1) { raw.AllowlistDigest = append(raw.AllowlistDigest, 0x11) }),
		"invalid name":     encodeV2(t, func(raw *matchedWorkloadV2ASN1) { raw.Name = ".api" }),
		"invalid role":     encodeV2(t, func(raw *matchedWorkloadV2ASN1) { raw.Role = "" }),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := UnmarshalMatchedWorkloadV2(der); err == nil {
				t.Fatal("unmarshal accepted a rejected boundary")
			}
		})
	}
}

// encodeV2 encodes the golden value after mutate, bypassing marshal's checks.
func encodeV2(t *testing.T, mutate func(*matchedWorkloadV2ASN1)) []byte {
	t.Helper()
	m := testMatchedWorkloadV2()
	raw := matchedWorkloadV2ASN1{
		Version:         matchedWorkloadV2Version,
		Name:            m.Name,
		Role:            m.Role,
		AllowlistDigest: m.AllowlistDigest[:],
	}
	mutate(&raw)
	der, err := asn1.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func withUTF8StringTagAt(der []byte, offset int) []byte {
	out := append([]byte(nil), der...)
	out[offset] = asn1.TagUTF8String
	return out
}

func TestMatchedWorkloadV1RefusesV2(t *testing.T) {
	t.Parallel()
	if _, err := UnmarshalMatchedWorkload(mustHex(t, goldenMatchedWorkloadV2DER)); err == nil {
		t.Fatal("the version 1 parser accepted a version 2 stamp")
	}
}

func TestMatchedWorkloadV2FromCert(t *testing.T) {
	t.Parallel()
	ext, err := MarshalMatchedWorkloadV2Extension(testMatchedWorkloadV2())
	if err != nil {
		t.Fatal(err)
	}
	v1, err := MarshalMatchedWorkloadExtension(testMatchedWorkload())
	if err != nil {
		t.Fatal(err)
	}
	t.Run("absent is nil", func(t *testing.T) {
		m, err := MatchedWorkloadV2FromCert(selfSignedWithExts(t))
		if err != nil || m != nil {
			t.Fatalf("m = %v, err = %v", m, err)
		}
		if m.IsRouter() {
			t.Fatal("a certificate without a stamp is the router")
		}
	})
	t.Run("version 1 fails closed", func(t *testing.T) {
		m, err := MatchedWorkloadV2FromCert(selfSignedWithExts(t, v1))
		if err == nil || m != nil {
			t.Fatalf("version 1 stamp: m = %v, err = %v", m, err)
		}
	})
	t.Run("duplicate fails closed", func(t *testing.T) {
		dup := &x509.Certificate{Extensions: []pkix.Extension{ext, ext}}
		m, err := MatchedWorkloadV2FromCert(dup)
		if err == nil || m != nil {
			t.Fatalf("duplicate extension: m = %v, err = %v", m, err)
		}
	})
	t.Run("SET instead of SEQUENCE fails closed", func(t *testing.T) {
		bad := ext
		bad.Value = append([]byte(nil), ext.Value...)
		bad.Value[0] = 0x31
		m, err := MatchedWorkloadV2FromCert(selfSignedWithExts(t, bad))
		if err == nil || m != nil {
			t.Fatalf("malformed extension: m = %v, err = %v", m, err)
		}
	})
}
