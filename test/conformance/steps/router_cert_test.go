package steps

import (
	"errors"
	"testing"
	"time"

	"github.com/cucumber/godog"
)

// sequence reads ders in turn, repeating the last, and counts its reads.
func sequence(reads *int, ders ...string) func() ([]byte, error) {
	return func() ([]byte, error) {
		der := ders[min(*reads, len(ders)-1)]
		*reads++
		return []byte(der), nil
	}
}

func TestWireIsPublished(t *testing.T) {
	errRead := errors.New("read failed")
	fixed := func(der string) func() ([]byte, error) {
		return func() ([]byte, error) { return []byte(der), nil }
	}
	failing := func(err error) func() ([]byte, error) {
		return func() ([]byte, error) { return nil, err }
	}

	for _, tc := range []struct {
		name          string
		wire          string
		readWire      func() ([]byte, error)
		readPublished func() ([]byte, error)
		want          bool
		wantErr       error
	}{
		{name: "the leaf already read is the published one", wire: "old", readWire: failing(errRead), readPublished: fixed("old"), want: true},
		{name: "a renewal after the first read", wire: "old", readWire: fixed("renewed"), readPublished: fixed("renewed"), want: true},
		{name: "the router presents another certificate", wire: "other", readWire: fixed("other"), readPublished: fixed("renewed")},
		{name: "the published certificate cannot be read", wire: "old", readWire: fixed("old"), readPublished: failing(errRead), wantErr: errRead},
		{name: "the wire cannot be read again", wire: "old", readWire: failing(errRead), readPublished: fixed("renewed"), wantErr: errRead},
		{name: "the backend cannot read the wire", wire: "old", readWire: failing(skipf("no wire")), readPublished: fixed("renewed"), wantErr: godog.ErrSkip},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// No time to settle: one attempt decides.
			got, err := wireIsPublished(0, []byte(tc.wire), tc.readWire, tc.readPublished)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error %v, want %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// The two attempts a second apart that these tests need.
const twoAttempts = 500 * time.Millisecond

// A renewal can also land between the two reads of a pair; the next pair
// settles it.
func TestWireIsPublishedReadsAnotherPair(t *testing.T) {
	var published, wire int
	got, err := wireIsPublished(twoAttempts, []byte("older"),
		sequence(&wire, "renewed"), sequence(&published, "old", "renewed"))
	if err != nil || !got {
		t.Fatalf("got %v, %v; want a match on the second pair", got, err)
	}
	if published != 2 || wire != 2 {
		t.Errorf("read the published certificate %d times and the wire %d, want 2 and 2", published, wire)
	}
}

// The published certificate catching up with a leaf read on an earlier
// attempt is no match: the router has moved on to another.
func TestWireIsPublishedDoesNotReuseAnEarlierLeaf(t *testing.T) {
	var published, wire int
	got, err := wireIsPublished(twoAttempts, []byte("a"),
		sequence(&wire, "c", "d"), sequence(&published, "b", "c"))
	if err != nil || got {
		t.Fatalf("got %v, %v; want no match", got, err)
	}
}

// A read that fails once, as a handshake in the middle of a renewal does,
// is tried again.
func TestWireIsPublishedRetriesAFailedRead(t *testing.T) {
	failed := false
	got, err := wireIsPublished(twoAttempts, []byte("old"),
		func() ([]byte, error) {
			if !failed {
				failed = true
				return nil, errors.New("handshake failed")
			}
			return []byte("renewed"), nil
		},
		func() ([]byte, error) { return []byte("renewed"), nil })
	if err != nil || !got {
		t.Fatalf("got %v, %v; want a match after the failed read", got, err)
	}
}
