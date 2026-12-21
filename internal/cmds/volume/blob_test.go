package volume

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func validVerity() Verity {
	return Verity{
		RootHash:   strings.Repeat("ab", verityHashBytes),
		Salt:       strings.Repeat("cd", 16),
		DataBlocks: 4,
		HashOffset: 4 * VerityBlockSize,
	}
}

func validBlob(t *testing.T) Blob {
	t.Helper()
	b, err := NewBlob("weights", testKey(), validVerity())
	if err != nil {
		t.Fatalf("new blob: %v", err)
	}
	return b
}

func TestBlobRoundTrips(t *testing.T) {
	t.Parallel()
	raw, err := validBlob(t).Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := DecodeBlob(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Name != "weights" {
		t.Fatalf("name = %q, want weights", got.Name)
	}
	key, err := got.DecodeKey()
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	if len(key) != KeyBytes {
		t.Fatalf("key is %d bytes, want %d", len(key), KeyBytes)
	}
	if got.Verity == nil || *got.Verity != validVerity() {
		t.Fatalf("verity: got %+v, want %+v", got.Verity, validVerity())
	}
}

func TestNewBlobRejectsWrongKeyLength(t *testing.T) {
	t.Parallel()
	if _, err := NewBlob("weights", make([]byte, 32), validVerity()); err == nil {
		t.Fatal("accepted a 32-byte key")
	}
}

// A document carrying more than this format describes is an error: silently
// dropping a field would let a future field be ignored by an old opener.
func TestDecodeBlobRejectsUnknownFields(t *testing.T) {
	t.Parallel()
	if _, err := DecodeBlob([]byte(`{"type":"c8s.volume/v1","key":"","verity":{},"extra":1}`)); err == nil {
		t.Fatal("accepted an unknown field")
	}
}

func TestDecodeBlobRejectsWrongType(t *testing.T) {
	t.Parallel()
	b := validBlob(t)
	b.Type = "c8s.volume/v2"
	raw, err := b.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := DecodeBlob(raw); err == nil {
		t.Fatal("accepted a foreign blob type")
	}
}

func TestValidateRejectsMalformedVerity(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*Blob){
		"root hash too short":  func(b *Blob) { b.Verity.RootHash = "abcd" },
		"root hash uppercase":  func(b *Blob) { b.Verity.RootHash = strings.ToUpper(b.Verity.RootHash) },
		"root hash not hex":    func(b *Blob) { b.Verity.RootHash = strings.Repeat("zz", verityHashBytes) },
		"salt empty":           func(b *Blob) { b.Verity.Salt = "" },
		"salt not hex":         func(b *Blob) { b.Verity.Salt = "nothex" },
		"zero data blocks":     func(b *Blob) { b.Verity.DataBlocks = 0 },
		"hash offset mismatch": func(b *Blob) { b.Verity.HashOffset = 1 },
	}
	for name, mutate := range cases {
		b := validBlob(t)
		mutate(&b)
		if err := b.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// hash_offset is where the opener starts reading the tree. If it disagreed with
// data_blocks the opener would hash the wrong bytes, so the two are checked
// against each other rather than trusted independently.
func TestValidateTiesHashOffsetToDataBlocks(t *testing.T) {
	t.Parallel()
	b := validBlob(t)
	b.Verity.DataBlocks = 9
	b.Verity.HashOffset = 9 * VerityBlockSize
	if err := b.Validate(); err != nil {
		t.Fatalf("consistent geometry rejected: %v", err)
	}
	b.Verity.DataBlocks = 10
	if err := b.Validate(); err == nil {
		t.Fatal("accepted data_blocks that disagree with hash_offset")
	}
}

func TestDecodeKeyFailsOnCorruptKey(t *testing.T) {
	t.Parallel()
	b := validBlob(t)
	b.Key = "not base64"
	if _, err := b.DecodeKey(); err == nil {
		t.Fatal("accepted a non-base64 key")
	}
}

func TestMutableBlobRoundTrips(t *testing.T) {
	t.Parallel()
	b, err := NewMutableBlob("weights", testKey())
	if err != nil {
		t.Fatalf("new mutable blob: %v", err)
	}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "verity") {
		t.Fatalf("mutable blob names verity: %s", raw)
	}
	got, err := DecodeBlob(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got.Mutable || got.Verity != nil {
		t.Fatalf("decoded %+v, want mutable with no verity", got)
	}
	if got.Name != "weights" {
		t.Fatalf("name = %q, want weights", got.Name)
	}
}

func TestBlobWithoutMutableFieldDecodesImmutable(t *testing.T) {
	t.Parallel()
	raw, err := validBlob(t).Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "mutable") {
		t.Fatalf("immutable blob names mutable: %s", raw)
	}
	got, err := DecodeBlob(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Mutable {
		t.Fatal("a blob without the field decoded as mutable")
	}
}

// The mode and the tree are one invariant: both present or both absent is a
// blob whose author's intent is unknowable, refused rather than disambiguated.
func TestValidateRejectsModeAndTreeMismatch(t *testing.T) {
	t.Parallel()
	both := validBlob(t)
	both.Mutable = true
	if err := both.Validate(); err == nil {
		t.Error("accepted mutable with verity geometry")
	}

	neither, err := NewMutableBlob("weights", testKey())
	if err != nil {
		t.Fatalf("new mutable blob: %v", err)
	}
	neither.Mutable = false
	if err := neither.Validate(); err == nil {
		t.Error("accepted immutable without verity geometry")
	}
}

func TestNewMutableBlobRejectsWrongKeyLength(t *testing.T) {
	t.Parallel()
	if _, err := NewMutableBlob("weights", make([]byte, 32)); err == nil {
		t.Fatal("accepted a 32-byte key")
	}
}

func TestBlobRejectsInvalidNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "Weights", "../weights", strings.Repeat("a", MaxNameLen+1)} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewBlob(name, testKey(), validVerity()); err == nil {
				t.Error("immutable constructor accepted an invalid name")
			}
			if _, err := NewMutableBlob(name, testKey()); err == nil {
				t.Error("mutable constructor accepted an invalid name")
			}
			mutable, err := NewMutableBlob("weights", testKey())
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range []Blob{validBlob(t), mutable} {
				b.Name = name
				raw, err := b.Marshal()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := DecodeBlob(raw); err == nil {
					t.Errorf("decoded an invalid name (mutable=%t)", b.Mutable)
				}
			}
		})
	}
}

func TestDecodeBlobRejectsMissingName(t *testing.T) {
	t.Parallel()
	raw, err := validBlob(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.ReplaceAll(string(raw), `"name":"weights",`, ""))
	if _, err := DecodeBlob(raw); err == nil {
		t.Fatal("accepted a nameless blob")
	}
}

func TestUnencryptedBlobRoundTripsWithNoKey(t *testing.T) {
	t.Parallel()
	b, err := NewUnencryptedBlob("weights", validVerity())
	if err != nil {
		t.Fatalf("new blob: %v", err)
	}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), `"key"`) {
		t.Errorf("unencrypted blob carries a key field: %s", raw)
	}
	got, err := DecodeBlob(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got.Unencrypted || got.Mutable || got.Verity == nil || *got.Verity != validVerity() {
		t.Fatalf("decoded %+v", got)
	}
	if _, err := got.DecodeKey(); err == nil {
		t.Error("decoded a key from an unencrypted blob")
	}
}

// Unencrypted is immutable and keyless: a key would be ignored, and a writable
// volume with neither key nor tree would protect nothing.
func TestValidateRejectsUnencryptedWithKeyOrMutable(t *testing.T) {
	t.Parallel()
	withKey := validBlob(t)
	withKey.Unencrypted = true
	if err := withKey.Validate(); err == nil {
		t.Error("accepted an unencrypted blob carrying a key")
	}

	mutable := Blob{Type: BlobType, Name: "weights", Unencrypted: true, Mutable: true}
	if err := mutable.Validate(); err == nil {
		t.Error("accepted a mutable unencrypted blob")
	}

	noTree := Blob{Type: BlobType, Name: "weights", Unencrypted: true}
	if err := noTree.Validate(); err == nil {
		t.Error("accepted an unencrypted blob without verity geometry")
	}

	noKey := validBlob(t)
	noKey.Key = ""
	if err := noKey.Validate(); err == nil {
		t.Error("accepted an encrypted blob without a key")
	}
}

func TestDecodeBlobRejectsStrictJSONViolations(t *testing.T) {
	t.Parallel()
	raw, err := validBlob(t).Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	target := []byte(`"name":"weights"`)
	if !bytes.Contains(raw, target) {
		t.Fatalf("encoded blob %s does not contain %s", raw, target)
	}
	dup := bytes.Replace(raw, target, []byte(`"name":"other","name":"weights"`), 1)
	if !json.Valid(dup) {
		t.Fatalf("duplicate-key fixture is not valid JSON: %s", dup)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "trailing document", data: slices.Concat(raw, []byte("{}"))},
		{name: "duplicate key", data: dup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeBlob(tc.data); err == nil {
				t.Fatalf("DecodeBlob accepted %s", tc.name)
			}
		})
	}
}
