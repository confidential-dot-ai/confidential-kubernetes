package published

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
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

func TestParseClusterPin(t *testing.T) {
	h := cdschain.Hash{0xab, 0xcd}
	want := ClusterPin{Cluster: "prod-1", Genesis: h}
	got, err := ParseClusterPin(want.String())
	if err != nil {
		t.Fatalf("ParseClusterPin(%q) = %v", want.String(), err)
	}
	if got != want {
		t.Fatalf("ParseClusterPin = %+v, want %+v", got, want)
	}
	for _, bad := range []string{
		"",
		"nocolon",
		":" + h.String(),
		"prod:",
		"prod:deadbeef",
		"prod:" + strings.ToUpper(h.String()),
		"prod:extra:" + h.String(),
	} {
		if _, err := ParseClusterPin(bad); err == nil {
			t.Errorf("ParseClusterPin(%q) succeeded, want error", bad)
		}
	}
}

func TestChainMatchesPin(t *testing.T) {
	g := cdschain.Hash{0x11}
	c := &Chain{State: &cdschain.State{Cluster: "lane", Genesis: g}}
	if err := c.MatchesPin(ClusterPin{Cluster: "lane", Genesis: g}); err != nil {
		t.Fatalf("MatchesPin matching = %v", err)
	}
	if c.Pin().String() != "lane:"+g.String() {
		t.Errorf("Pin() = %q, want %q", c.Pin().String(), "lane:"+g.String())
	}
	if err := c.MatchesPin(ClusterPin{Cluster: "other", Genesis: g}); err == nil || !strings.Contains(err.Error(), "cluster") {
		t.Errorf("MatchesPin wrong cluster = %v, want cluster error", err)
	}
	if err := c.MatchesPin(ClusterPin{Cluster: "lane", Genesis: cdschain.Hash{0x22}}); err == nil || !strings.Contains(err.Error(), "genesis") {
		t.Errorf("MatchesPin wrong genesis = %v, want genesis error", err)
	}
}

func TestParseHeadRefAndCheckFloor(t *testing.T) {
	h0, h1, h2 := cdschain.Hash{0x01}, cdschain.Hash{0x02}, cdschain.Hash{0x03}
	ref, err := ParseHeadRef("2:" + h2.String())
	if err != nil {
		t.Fatalf("ParseHeadRef = %v", err)
	}
	if ref.Seq != 2 || ref.Hash != h2 || ref.String() != "2:"+h2.String() {
		t.Fatalf("ParseHeadRef = %+v (%q)", ref, ref.String())
	}
	if _, err := ParseHeadRef("bad"); err == nil {
		t.Error("ParseHeadRef(bad) succeeded, want error")
	}

	c := &Chain{Hashes: []cdschain.Hash{h0, h1, h2}}
	head := HeadRef{Seq: 2, Hash: h2}
	// Exact head and ancestor floor both pass.
	if err := c.CheckFloor(head, HeadRef{Seq: 2, Hash: h2}); err != nil {
		t.Errorf("CheckFloor exact head = %v", err)
	}
	if err := c.CheckFloor(head, HeadRef{Seq: 1, Hash: h1}); err != nil {
		t.Errorf("CheckFloor ancestor = %v", err)
	}
	// Rollback: attested head seq < floor seq.
	if err := c.CheckFloor(HeadRef{Seq: 1, Hash: h1}, HeadRef{Seq: 2, Hash: h2}); err == nil || !strings.Contains(err.Error(), "older than floor") {
		t.Errorf("CheckFloor rollback = %v, want rollback error", err)
	}
	// Fork: chain holds different hash at floor seq.
	if err := c.CheckFloor(head, HeadRef{Seq: 1, Hash: cdschain.Hash{0xff}}); err == nil || !strings.Contains(err.Error(), "at seq 1") {
		t.Errorf("CheckFloor fork = %v, want fork error", err)
	}
	// Beyond chain length.
	if err := c.CheckFloor(HeadRef{Seq: 5, Hash: h2}, HeadRef{Seq: 5, Hash: h2}); err == nil || !strings.Contains(err.Error(), "does not reach floor") {
		t.Errorf("CheckFloor beyond chain = %v, want length error", err)
	}
}

func TestLoadTAImagesFromManifest(t *testing.T) {
	tdxFixture := filepath.Join("..", "..", "internal", "cmds", "measurements", "testdata", "confos-tdx-manifest.json")
	snpFixture := filepath.Join("..", "..", "internal", "cmds", "measurements", "testdata", "confos-snp-manifest.json")

	tdxBytes, err := os.ReadFile(tdxFixture)
	if err != nil {
		t.Fatal(err)
	}
	tdxSum := sha256.Sum256(tdxBytes)
	tdxHex := hex.EncodeToString(tdxSum[:])

	// TDX auto-detect family without digest check.
	rv, err := LoadTAImagesFromManifest(tdxFixture, "", teetypes.FamilyUnknown)
	if err != nil {
		t.Fatalf("LoadTAImagesFromManifest(tdx) = %v", err)
	}
	if rv.Family != teetypes.FamilyTDX || len(rv.Images) != 1 {
		t.Fatalf("tdx rv = family %s, %d images; want tdx, 1", rv.Family, len(rv.Images))
	}
	if len(rv.Images[0].Digest) != 48 || len(rv.Images[0].Registers[1]) != 48 || len(rv.Images[0].Registers[2]) != 48 {
		t.Errorf("tdx image missing MRTD/RTMR1/RTMR2: %+v", rv.Images[0])
	}

	// TDX with bare hex digest and sha256: prefixed digest.
	if _, err := LoadTAImagesFromManifest(tdxFixture, tdxHex, teetypes.FamilyTDX); err != nil {
		t.Errorf("LoadTAImagesFromManifest(tdx, bare hex) = %v", err)
	}
	if _, err := LoadTAImagesFromManifest(tdxFixture, "sha256:"+tdxHex, teetypes.FamilyUnknown); err != nil {
		t.Errorf("LoadTAImagesFromManifest(tdx, sha256:hex) = %v", err)
	}

	// SNP auto-detect family produces one pin per SMP variant.
	snpRV, err := LoadTAImagesFromManifest(snpFixture, "", teetypes.FamilyUnknown)
	if err != nil {
		t.Fatalf("LoadTAImagesFromManifest(snp) = %v", err)
	}
	if snpRV.Family != teetypes.FamilySNP || len(snpRV.Images) != 4 {
		t.Fatalf("snp rv = family %s, %d images; want sev-snp, 4", snpRV.Family, len(snpRV.Images))
	}

	// Digest mismatch fails closed.
	wrongDigest := strings.Repeat("00", 32)
	if _, err := LoadTAImagesFromManifest(tdxFixture, wrongDigest, teetypes.FamilyUnknown); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Errorf("wrong digest = %v, want digest mismatch", err)
	}
	// Malformed expected digest fails closed.
	if _, err := LoadTAImagesFromManifest(tdxFixture, "not-hex", teetypes.FamilyUnknown); err == nil {
		t.Error("malformed digest succeeded, want error")
	}
	// Wrong family fails closed.
	if _, err := LoadTAImagesFromManifest(tdxFixture, "", teetypes.FamilySNP); err == nil || !strings.Contains(err.Error(), "built for") {
		t.Errorf("wrong family = %v, want family mismatch", err)
	}
}
