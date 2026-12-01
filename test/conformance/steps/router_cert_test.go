package steps

import (
	"errors"
	"testing"
)

func TestWireIsPublished(t *testing.T) {
	old, renewed, other := []byte("old"), []byte("renewed"), []byte("other")
	errRead := errors.New("read failed")
	fixed := func(der []byte) func() ([]byte, error) {
		return func() ([]byte, error) { return der, nil }
	}
	failing := func() ([]byte, error) { return nil, errRead }

	for _, tc := range []struct {
		name          string
		wire          []byte
		readWire      func() ([]byte, error)
		readPublished func() ([]byte, error)
		want          bool
		wantErr       error
	}{
		{name: "the leaf already read is the published one", wire: old, readWire: failing, readPublished: fixed(old), want: true},
		{name: "a renewal after the first read", wire: old, readWire: fixed(renewed), readPublished: fixed(renewed), want: true},
		{name: "the router presents another certificate", wire: other, readWire: fixed(other), readPublished: fixed(renewed)},
		{name: "the published certificate cannot be read", wire: old, readWire: fixed(old), readPublished: failing, wantErr: errRead},
		{name: "the wire cannot be read again", wire: old, readWire: failing, readPublished: fixed(renewed), wantErr: errRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// No time to settle: one pair, read together, decides.
			got, err := wireIsPublished(0, tc.wire, tc.readWire, tc.readPublished)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error %v, want %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// A renewal can also land between the two reads of a pair; the next pair,
// a second later, settles it.
func TestWireIsPublishedReadsAnotherPair(t *testing.T) {
	published := [][]byte{[]byte("old"), []byte("renewed")}
	reads := 0
	got, err := wireIsPublished(certSettle, []byte("older"),
		func() ([]byte, error) { return []byte("renewed"), nil },
		func() ([]byte, error) {
			der := published[min(reads, len(published)-1)]
			reads++
			return der, nil
		})
	if err != nil || !got {
		t.Fatalf("got %v, %v; want a match on the second pair", got, err)
	}
	if reads != 2 {
		t.Errorf("read the published certificate %d times, want 2", reads)
	}
}
