package published

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// ReportData separates cluster, key and time.
func TestReportDataSeparatesItsInputs(t *testing.T) {
	key := func() *ecdsa.PublicKey {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return &k.PublicKey
	}
	a, b := key(), key()
	g, h := cdschain.Hash{1}, HeadRef{Seq: 2, Hash: cdschain.Hash{3}}
	base, err := ReportData("lane", a, g, h, 100)
	if err != nil || len(base) != 48 {
		t.Fatalf("ReportData = %d bytes, %v; want 48", len(base), err)
	}
	for name, args := range map[string]struct {
		cluster string
		key     *ecdsa.PublicKey
		genesis cdschain.Hash
		head    HeadRef
		at      int64
	}{
		"cluster": {"lane2", a, g, h, 100},
		"key":     {"lane", b, g, h, 100},
		"genesis": {"lane", a, cdschain.Hash{9}, h, 100},
		"head":    {"lane", a, g, HeadRef{Seq: 3, Hash: h.Hash}, 100},
		"time":    {"lane", a, g, h, 101},
	} {
		other, err := ReportData(args.cluster, args.key, args.genesis, args.head, args.at)
		if err != nil || string(other) == string(base) {
			t.Errorf("another %s gives the same report data (%v)", name, err)
		}
	}
}

// A TDX image is the same only with the same MRTD, RTMR[1] and RTMR[2];
// RTMR[3] carries the node's runtime history, so it does not count.
func TestSameImage(t *testing.T) {
	reg := func(b byte) []byte { return bytes.Repeat([]byte{b}, 48) }
	pin := func(mrtd, rtmr1, rtmr2, rtmr3 byte) remote.ImagePin {
		return remote.ImagePin{Digest: reg(mrtd), Registers: map[int][]byte{1: reg(rtmr1), 2: reg(rtmr2), 3: reg(rtmr3)}}
	}
	ta := pin(1, 2, 3, 4)
	for _, tc := range []struct {
		name string
		pin  remote.ImagePin
		want bool
	}{
		{"same", pin(1, 2, 3, 4), true},
		{"other_rtmr3", pin(1, 2, 3, 9), true},
		{"other_mrtd", pin(9, 2, 3, 4), false},
		{"other_rtmr1", pin(1, 9, 3, 4), false},
		{"other_rtmr2", pin(1, 2, 9, 4), false},
	} {
		if got := sameImage(ta, tc.pin); got != tc.want {
			t.Errorf("%s: sameImage = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// An image list that pins a launch file accepts only a build binding that
// file; one that pins none accepts any.
func TestSameLaunch(t *testing.T) {
	build := remote.ImagePin{LaunchFile: []byte("schemaVersion: c8s-ta/v1\n")}
	digest, err := runtimemeasure.LaunchFileDigest(teetypes.FamilyTDX, build.LaunchFile)
	if err != nil {
		t.Fatal(err)
	}
	other := []byte("schemaVersion: c8s-ta/v1\nclusterID: other\n")
	for _, tc := range []struct {
		name  string
		image remote.ImagePin
		want  bool
	}{
		{"none", remote.ImagePin{}, true},
		{"same_file", remote.ImagePin{LaunchFile: build.LaunchFile}, true},
		{"other_file", remote.ImagePin{LaunchFile: other}, false},
		{"same_digest", remote.ImagePin{LaunchFileDigest: digest}, true},
		{"other_digest", remote.ImagePin{LaunchFileDigest: bytes.Repeat([]byte{1}, len(digest))}, false},
	} {
		if got := sameLaunch(teetypes.FamilyTDX, build, tc.image); got != tc.want {
			t.Errorf("%s: sameLaunch = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// countPages takes pages of one entry each, the page from seq n holding
// entry n, up to size entries.
type countPages struct{ next, size uint64 }

func (p *countPages) Next() uint64 { return p.next }

func (p *countPages) AddPage(data []byte) error {
	if string(data) == "entry" {
		p.next++
	}
	return nil
}

func (p *countPages) get(_ context.Context, url string) ([]byte, error) {
	from, err := strconv.ParseUint(url[strings.LastIndex(url, "=")+1:], 10, 64)
	if err != nil || from != p.next {
		return nil, errors.New("not the page from Next")
	}
	if from >= p.size {
		return []byte("end"), nil
	}
	return []byte("entry"), nil
}

// ReadLog reads from Next until a page adds nothing, and refuses a log of
// more pages than its limit.
func TestReadLog(t *testing.T) {
	pages := &countPages{next: 2, size: 5}
	if err := ReadLog(t.Context(), pages.get, "https://router", pages, 4); err != nil || pages.next != 5 {
		t.Errorf("ReadLog(from 2, 5 entries, limit 4) = %v, next %d; want nil, next 5", err, pages.next)
	}
	pages = &countPages{size: 5}
	var limit *PageLimitError
	if err := ReadLog(t.Context(), pages.get, "https://router", pages, 5); !errors.As(err, &limit) || limit.Pages != 5 {
		t.Errorf("ReadLog(5 entries, limit 5) = %v, want a PageLimitError of 5 pages", err)
	}
}
