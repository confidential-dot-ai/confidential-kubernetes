package keyset

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func TestDigest(t *testing.T) {
	a, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(domain string, keys ...*ecdsa.PrivateKey) [sha256.Size]byte {
		t.Helper()
		var pubs []*ecdsa.PublicKey
		for _, k := range keys {
			pubs = append(pubs, &k.PublicKey)
		}
		d, err := Digest(domain, pubs)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	ab := digest("x\x00", a, b)
	for _, tc := range []struct {
		name string
		got  [sha256.Size]byte
		same bool
	}{
		{
			name: "reordered",
			got:  digest("x\x00", b, a),
			same: true,
		},
		{
			name: "duplicated",
			got:  digest("x\x00", a, b, a),
			same: true,
		},
		{
			name: "other domain",
			got:  digest("y\x00", a, b),
		},
		{
			name: "subset",
			got:  digest("x\x00", a),
		},
	} {
		if (tc.got == ab) != tc.same {
			t.Errorf("%s: Digest = %x, want equal to %x: %t", tc.name, tc.got, ab, tc.same)
		}
	}
	if got, want := digest("x\x00"), sha256.Sum256([]byte("x\x00")); got != want {
		t.Errorf("Digest(empty set) = %x, want %x", got, want)
	}
	if _, err := Digest("x\x00", []*ecdsa.PublicKey{nil}); err == nil {
		t.Error("Digest(nil key) succeeded")
	}
}
