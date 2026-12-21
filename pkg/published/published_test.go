package published

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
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

func TestReportDataClusterLengthLimit(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g, h := cdschain.Hash{1}, HeadRef{Seq: 0, Hash: cdschain.Hash{1}}
	if _, err := ReportData(strings.Repeat("a", 255), &k.PublicKey, g, h, 100); err != nil {
		t.Fatalf("ReportData(255-byte cluster) = %v, want nil", err)
	}
	if _, err := ReportData(strings.Repeat("a", 256), &k.PublicKey, g, h, 100); err == nil {
		t.Fatal("ReportData(256-byte cluster) = nil, want error")
	}
}

func TestCAEvidenceCheckCertificateValidation(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	makeCA := func(notBefore, notAfter time.Time, signer *ecdsa.PrivateKey) string {
		t.Helper()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "c8s Mesh CA"},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			BasicConstraintsValid: true,
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return string(certutil.EncodeCertPEM(der))
	}

	genesis := cdschain.Hash{1}
	chain := &Chain{
		State:  &cdschain.State{Cluster: "lane", Genesis: genesis, CAKey: &caKey.PublicKey},
		Hashes: []cdschain.Hash{genesis},
	}
	baseEvidence := func(caPEM string) CAEvidence {
		return CAEvidence{
			Cluster:  "lane",
			CACert:   caPEM,
			Genesis:  genesis,
			Head:     HeadRef{Seq: 0, Hash: genesis},
			IssuedAt: now.Add(-time.Minute).Unix(),
		}
	}

	validPEM := makeCA(now.Add(-time.Hour), now.Add(time.Hour), caKey)
	if _, _, err := baseEvidence(validPEM).Check(chain, now); err != nil {
		t.Fatalf("Check(valid self-signed CA) = %v, want nil", err)
	}

	rewrappedPEM := makeCA(now.Add(-time.Hour), now.Add(time.Hour), otherKey)
	if _, _, err := baseEvidence(rewrappedPEM).Check(chain, now); err == nil {
		t.Error("Check(re-wrapped CA signed by another key) = nil, want error")
	}

	expiredPEM := makeCA(now.Add(-2*time.Hour), now.Add(-time.Minute), caKey)
	if _, _, err := baseEvidence(expiredPEM).Check(chain, now); err == nil {
		t.Error("Check(expired CA) = nil, want error")
	}

	withinSkewPEM := makeCA(now.Add(time.Minute), now.Add(2*time.Hour), caKey)
	if _, _, err := baseEvidence(withinSkewPEM).Check(chain, now); err != nil {
		t.Errorf("Check(CA NotBefore within ClockAllowance) = %v, want nil", err)
	}

	notYetValidPEM := makeCA(now.Add(ClockAllowance+time.Minute), now.Add(2*time.Hour), caKey)
	if _, _, err := baseEvidence(notYetValidPEM).Check(chain, now); err == nil {
		t.Error("Check(not-yet-valid CA) = nil, want error")
	}
}

// An accepted launch file whose seed holds a grant a newer pinning rule
// refuses (an env the host chooses) still verifies.
func TestSeedAllowlistKeepsAnEntryANewerRuleRefuses(t *testing.T) {
	workloads := `{"schema":"c8s.allowlist/v1","workloads":{"w":{"containers":[{"digest":"sha256:` + strings.Repeat("1", 64) +
		`","command":{"policy":"exact","argv":["/app"]},"args":{"policy":"deny"},"env":{"policy":"any"}}],"secrets":{"policy":"allow","read":["/s"]}}}}`
	if _, err := allowlist.ParseJSON([]byte(workloads)); err == nil {
		t.Fatal("ParseJSON(seed) = nil, want the grant refused")
	}
	launch := "schemaVersion: c8s-ta/v1\nworkloads: " + strconv.Quote(workloads) + "\n"
	state := &cdschain.State{Accepted: []cdschain.Build{{Measurements: testutil.TAPinDocument(testutil.TestMeasurement, launch), Version: "v1.0.0"}}}
	seed, err := seedAllowlist(state)
	if err != nil {
		t.Fatalf("seedAllowlist = %v, want nil", err)
	}
	if !strings.Contains(string(seed), `"secrets"`) {
		t.Fatalf("seedAllowlist = %s, want the grant kept", seed)
	}
}
