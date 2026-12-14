package armtls

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"
)

func testHeadStamp() HeadStamp {
	return HeadStamp{Seq: 7, Hash: [sha256.Size]byte(bytes.Repeat([]byte{0x33}, sha256.Size))}
}

// goldenHeadStampDER is the one canonical encoding of {7, 0x33*32}, shared
// with any other parser of this extension.
const goldenHeadStampDER = "3025020107" +
	"04203333333333333333333333333333333333333333333333333333333333333333"

func TestHeadStamp_GoldenVector(t *testing.T) {
	ext, err := MarshalHeadStampExtension(testHeadStamp())
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(ext.Value); got != goldenHeadStampDER {
		t.Errorf("DER = %s, want %s", got, goldenHeadStampDER)
	}
	if ext.Critical || !ext.Id.Equal(OIDHeadStamp) {
		t.Errorf("extension = %v critical=%v, want %v non-critical", ext.Id, ext.Critical, OIDHeadStamp)
	}
	got, err := UnmarshalHeadStamp(ext.Value)
	if err != nil || got != testHeadStamp() {
		t.Errorf("UnmarshalHeadStamp(golden) = %+v, %v, want %+v", got, err, testHeadStamp())
	}
}

func TestHeadStamp_RoundTripsTheSeqRange(t *testing.T) {
	for _, seq := range []uint64{0, 127, 128, 1<<63 - 1, 1 << 63, ^uint64(0)} {
		want := HeadStamp{Seq: seq, Hash: testHeadStamp().Hash}
		ext, err := MarshalHeadStampExtension(want)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := UnmarshalHeadStamp(ext.Value); err != nil || got != want {
			t.Errorf("round trip of seq %d = %+v, %v", seq, got, err)
		}
	}
}

func TestUnmarshalHeadStamp_RejectsNonCanonical(t *testing.T) {
	golden, err := hex.DecodeString(goldenHeadStampDER)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(seq *big.Int, hash []byte, extra ...int) []byte {
		t.Helper()
		var der []byte
		var err error
		if len(extra) > 0 {
			der, err = asn1.Marshal(struct {
				Seq   *big.Int
				Hash  []byte
				Extra int
			}{seq, hash, extra[0]})
		} else {
			der, err = asn1.Marshal(headStampASN1{Seq: seq, Hash: hash})
		}
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	hash := bytes.Repeat([]byte{0x33}, sha256.Size)
	tests := []struct {
		name string
		der  []byte
	}{
		{name: "empty", der: []byte{}},
		{name: "truncated", der: golden[:len(golden)-1]},
		{name: "trailing_bytes", der: append(append([]byte(nil), golden...), 0x00)},
		{name: "extra_field", der: encode(big.NewInt(7), hash, 5)},
		{name: "short_hash", der: encode(big.NewInt(7), hash[:31])},
		{name: "long_hash", der: encode(big.NewInt(7), append(hash, 0x33))},
		{name: "negative_seq", der: encode(big.NewInt(-1), hash)},
		{name: "seq_over_64_bits", der: encode(new(big.Int).Lsh(big.NewInt(1), 64), hash)},
		{name: "non_minimal_length", der: append([]byte{0x30, 0x81, golden[1]}, golden[2:]...)},
		{name: "non_minimal_seq", der: append([]byte{0x30, 0x26, 0x02, 0x02, 0x00, 0x07}, golden[5:]...)},
		{name: "not_a_sequence", der: []byte{0x02, 0x01, 0x01}},
		{name: "empty_sequence", der: []byte{0x30, 0x00}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := UnmarshalHeadStamp(tc.der); err == nil {
				t.Errorf("UnmarshalHeadStamp(%x) = %+v, want an error", tc.der, got)
			}
		})
	}
}

// A leaf carries at most one non-critical stamp: absence is false, and damage,
// duplication or a critical flag are errors a verifier must not read as
// absence.
func TestHeadStampFromCert(t *testing.T) {
	ext, err := MarshalHeadStampExtension(testHeadStamp())
	if err != nil {
		t.Fatal(err)
	}
	if got, ok, err := HeadStampFromCert(selfSignedWithExts(t)); err != nil || ok {
		t.Errorf("HeadStampFromCert(no stamp) = %+v, %v, %v, want absent", got, ok, err)
	}
	if got, ok, err := HeadStampFromCert(selfSignedWithExts(t, ext)); err != nil || !ok || got != testHeadStamp() {
		t.Errorf("HeadStampFromCert(stamp) = %+v, %v, %v, want %+v", got, ok, err, testHeadStamp())
	}

	damaged := ext
	damaged.Value = ext.Value[:len(ext.Value)-1]
	critical := ext
	critical.Critical = true
	// x509.CreateCertificate refuses a duplicate extension, so the parser is
	// driven with hand-built certificate values.
	tests := []struct {
		name       string
		extensions []pkix.Extension
	}{
		{name: "damaged", extensions: []pkix.Extension{damaged}},
		{name: "duplicated", extensions: []pkix.Extension{ext, ext}},
		{name: "critical", extensions: []pkix.Extension{critical}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := HeadStampFromCert(&x509.Certificate{Extensions: tc.extensions})
			if err == nil {
				t.Errorf("HeadStampFromCert(%s) = %+v, %v, want an error", tc.name, got, ok)
			}
		})
	}
}
