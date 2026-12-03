package localverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/kds"
	"github.com/google/go-sev-guest/verify/trust"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
)

var (
	// Both CRLs are current from 2026-09-22 to 2026-11-09T01:00:00Z.
	crlDay          = time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	crlThisUpdate   = time.Date(2026, 9, 22, 7, 31, 33, 0, time.UTC)
	crlNextUpdate   = time.Date(2026, 11, 9, 1, 0, 0, 0, time.UTC)
	vcekNotBefore   = time.Date(2026, 2, 19, 23, 50, 30, 0, time.UTC)
	vcekNotAfter    = time.Date(2033, 2, 19, 23, 50, 30, 0, time.UTC)
	tcb27           = teetypes.SnpTcb{Bootloader: 10, Snp: 27, Microcode: 27}
	tcb28           = teetypes.SnpTcb{Bootloader: 10, Snp: 27, Microcode: 28}
	genoaMinTCB     = generation.MinTCB{Bootloader: 10, SNP: 27, Microcode: 27}
	otherChip       = [64]byte{0x0c}
	genoaCRLURL     = "https://kdsintf.amd.com/vcek/v1/Genoa/crl"
	vcek27Fixture   = "testdata/amd/vcek_genoa_27_27.der"
	vcek28Fixture   = "testdata/amd/amd_vcek_genoa.der"
	genoaCRLFixture = "testdata/amd/amd_crl_genoa.der"
	milanCRLFixture = "testdata/amd/amd_crl_milan.der"
)

func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fixtureChip is the chip both fixture VCEKs are issued for.
func fixtureChip(t *testing.T) [64]byte {
	t.Helper()
	cert, err := x509.ParseCertificate(readFixture(t, vcek27Fixture))
	if err != nil {
		t.Fatal(err)
	}
	issuedFor, err := kds.VcekCertificateExtensions(cert)
	if err != nil {
		t.Fatal(err)
	}
	return [64]byte(issuedFor.HWID)
}

func vcekURL(chip [64]byte, tcb teetypes.SnpTcb) string {
	return fmt.Sprintf("https://kdsintf.amd.com/vcek/v1/Genoa/%x?blSPL=%02d&teeSPL=%02d&snpSPL=%02d&ucodeSPL=%02d",
		chip[:], tcb.Bootloader, tcb.Tee, tcb.Snp, tcb.Microcode)
}

// genoaGeneration enrolls the fixture chip at both fixture TCBs.
func genoaGeneration(t *testing.T) generation.Generation {
	t.Helper()
	chip := fixtureChip(t)
	return generation.Generation{
		PreparedAt: crlDay,
		SNPMinTCB:  map[string]generation.MinTCB{"Genoa": genoaMinTCB},
		Objects: []generation.Object{
			{URL: vcekURL(chip, tcb27), Body: readFixture(t, vcek27Fixture)},
			{URL: vcekURL(chip, tcb28), Body: readFixture(t, vcek28Fixture)},
			{URL: genoaCRLURL, Body: readFixture(t, genoaCRLFixture)},
		},
	}
}

// checkGeneration parses g's file and checks it.
func checkGeneration(t *testing.T, g generation.Generation) error {
	t.Helper()
	file, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := generation.Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	_, err = CheckAMDGeneration(parsed)
	return err
}

func objectAt(t *testing.T, g *generation.Generation, address string) *generation.Object {
	t.Helper()
	for i := range g.Objects {
		if g.Objects[i].URL == address {
			return &g.Objects[i]
		}
	}
	t.Fatalf("no object at %s", address)
	return nil
}

func flipLastByte(b []byte) []byte {
	flipped := append([]byte(nil), b...)
	flipped[len(flipped)-1] ^= 1
	return flipped
}

func TestCheckAMDGenerationAcceptsKDSObjects(t *testing.T) {
	if err := checkGeneration(t, genoaGeneration(t)); err != nil {
		t.Fatal(err)
	}
}

func TestCheckAMDGenerationRefusesAnIntelGeneration(t *testing.T) {
	intel := generation.Generation{
		PreparedAt: crlDay,
		Objects: []generation.Object{
			{URL: "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00a06d080000", Body: []byte("{}"), IssuerChain: "chain"},
			{URL: "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity", Body: []byte("{}"), IssuerChain: "chain"},
			{URL: "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der", Body: []byte("{}"), IssuerChain: "chain"},
			{URL: "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der", Body: []byte{0x30, 0x00}},
		},
	}
	if err := checkGeneration(t, intel); err == nil {
		t.Fatal("checked an Intel generation as AMD")
	}
}

func TestCheckAMDGenerationHoldsTheCRLToItsWindow(t *testing.T) {
	for at, current := range map[time.Time]bool{
		crlThisUpdate.Add(-time.Second): false,
		crlThisUpdate:                   true,
		crlNextUpdate:                   true,
		crlNextUpdate.Add(time.Second):  false,
		crlNextUpdate.AddDate(0, 0, 6):  false,
	} {
		g := genoaGeneration(t)
		g.Objects = g.Objects[:1]
		g.Objects = append(g.Objects, generation.Object{URL: genoaCRLURL, Body: readFixture(t, genoaCRLFixture)})
		g.PreparedAt = at
		if err := checkGeneration(t, g); (err == nil) != current {
			t.Errorf("prepared at %s: %v, want current %t", at, err, current)
		}
	}
}

func TestCheckAMDGenerationRefuses(t *testing.T) {
	chip := fixtureChip(t)
	vcek27 := vcekURL(chip, tcb27)
	vcek28 := vcekURL(chip, tcb28)
	for name, change := range map[string]func(*generation.Generation){
		"VCEKs under each other's TCB": func(g *generation.Generation) {
			a, b := objectAt(t, g, vcek27), objectAt(t, g, vcek28)
			a.Body, b.Body = b.Body, a.Body
		},
		"a VCEK under another chip": func(g *generation.Generation) {
			objectAt(t, g, vcek27).URL = vcekURL(otherChip, tcb27)
		},
		"a VCEK under the Milan family": func(g *generation.Generation) {
			objectAt(t, g, vcek27).URL = strings.Replace(vcek27, "/Genoa/", "/Milan/", 1)
			g.Objects = append(g.Objects, generation.Object{URL: "https://kdsintf.amd.com/vcek/v1/Milan/crl", Body: readFixture(t, milanCRLFixture)})
			g.SNPMinTCB["Milan"] = genoaMinTCB
		},
		"the Milan CRL as Genoa's": func(g *generation.Generation) {
			objectAt(t, g, genoaCRLURL).Body = readFixture(t, milanCRLFixture)
		},
		"a VCEK with a bad signature": func(g *generation.Generation) {
			objectAt(t, g, vcek28).Body = flipLastByte(readFixture(t, vcek28Fixture))
		},
		"a CRL with a bad signature": func(g *generation.Generation) {
			objectAt(t, g, genoaCRLURL).Body = flipLastByte(readFixture(t, genoaCRLFixture))
		},
		"a VCEK with trailing bytes": func(g *generation.Generation) {
			objectAt(t, g, vcek28).Body = append(readFixture(t, vcek28Fixture), 0)
		},
		"a CRL with trailing bytes": func(g *generation.Generation) {
			objectAt(t, g, genoaCRLURL).Body = append(readFixture(t, genoaCRLFixture), 0)
		},
		"a VCEK below the family's minimum TCB": func(g *generation.Generation) {
			g.SNPMinTCB["Genoa"] = generation.MinTCB{Bootloader: 10, SNP: 27, Microcode: 28}
		},
	} {
		g := genoaGeneration(t)
		change(&g)
		if err := checkGeneration(t, g); err == nil {
			t.Errorf("accepted a generation with %s", name)
		}
	}
}

func TestCheckEnrolledVCEKComparesEachComponentWithTheMinimum(t *testing.T) {
	genoa := genoaRoots(t)
	vcek := generation.EnrolledVCEK{Family: "Genoa", ChipID: fixtureChip(t), TCB: tcb27, DER: readFixture(t, vcek27Fixture), MinTCB: tcb27}
	if err := checkEnrolledVCEK(vcek, genoa, crlDay); err != nil {
		t.Fatalf("refused a VCEK at its family's minimum TCB: %v", err)
	}
	for name, raise := range map[string]func(*teetypes.SnpTcb){
		"bootloader": func(m *teetypes.SnpTcb) { m.Bootloader++ },
		"tee":        func(m *teetypes.SnpTcb) { m.Tee++ },
		"snp":        func(m *teetypes.SnpTcb) { m.Snp++ },
		"microcode":  func(m *teetypes.SnpTcb) { m.Microcode++ },
	} {
		above := vcek
		raise(&above.MinTCB)
		if err := checkEnrolledVCEK(above, genoa, crlDay); err == nil {
			t.Errorf("accepted a VCEK one below the minimum %s", name)
		}
	}
}

func TestCheckEnrolledVCEKHoldsTheVCEKToItsValidity(t *testing.T) {
	genoa := genoaRoots(t)
	vcek := generation.EnrolledVCEK{Family: "Genoa", ChipID: fixtureChip(t), TCB: tcb27, DER: readFixture(t, vcek27Fixture), MinTCB: tcb27}
	for at, valid := range map[time.Time]bool{
		vcekNotBefore.Add(-time.Second): false,
		vcekNotBefore:                   true,
		vcekNotAfter:                    true,
		vcekNotAfter.Add(time.Second):   false,
	} {
		if err := checkEnrolledVCEK(vcek, genoa, at); (err == nil) != valid {
			t.Errorf("at %s: %v, want valid %t", at, err, valid)
		}
	}
}

func TestCheckVCEKCRLRequiresItsNumberFloor(t *testing.T) {
	crl := readFixture(t, genoaCRLFixture)
	if err := checkVCEKCRL(crl, genoaRoots(t), 11, crlDay); err != nil {
		t.Fatalf("refused CRL Number 11 at floor 11: %v", err)
	}
	if err := checkVCEKCRL(crl, genoaRoots(t), 12, crlDay); err == nil {
		t.Fatal("accepted CRL Number 11 at floor 12")
	}
}

func TestCheckVCEKCRLRefusesARevokedASK(t *testing.T) {
	roots := issuedRoots(t)
	listing := func(serials ...*big.Int) []byte {
		var entries []x509.RevocationListEntry
		for _, serial := range serials {
			entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: crlDay.Add(-time.Hour)})
		}
		return issuedCRL(t, roots, entries)
	}
	if err := checkVCEKCRL(listing(big.NewInt(99)), roots.ProductCerts, 11, crlDay); err != nil {
		t.Fatalf("refused a CRL that revokes another key: %v", err)
	}
	if err := checkVCEKCRL(listing(big.NewInt(99), roots.Ask.SerialNumber), roots.ProductCerts, 11, crlDay); err == nil {
		t.Fatal("accepted a CRL that revokes the ASK")
	}
}

func genoaRoots(t *testing.T) *trust.ProductCerts {
	t.Helper()
	roots, err := trust.GetDefaultRootCerts("Genoa")
	if err != nil {
		t.Fatal(err)
	}
	return roots.ProductCerts
}

// testRoots is an ARK and ASK the test issues, and the ARK's key.
type testRoots struct {
	*trust.ProductCerts
	arkKey *ecdsa.PrivateKey
}

func issuedRoots(t *testing.T) testRoots {
	t.Helper()
	arkKey := newKey(t)
	arkTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ARK-Test"},
		NotBefore:             crlDay.AddDate(-1, 0, 0),
		NotAfter:              crlDay.AddDate(1, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	ark := issue(t, arkTemplate, arkTemplate, &arkKey.PublicKey, arkKey)
	askTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "ASK-Test"},
		NotBefore:             arkTemplate.NotBefore,
		NotAfter:              arkTemplate.NotAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	ask := issue(t, askTemplate, ark, &newKey(t).PublicKey, arkKey)
	return testRoots{ProductCerts: &trust.ProductCerts{Ark: ark, Ask: ask}, arkKey: arkKey}
}

func issuedCRL(t *testing.T, roots testRoots, entries []x509.RevocationListEntry) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(11),
		ThisUpdate:                crlDay.Add(-time.Hour),
		NextUpdate:                crlDay.Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, roots.Ark, roots.arkKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func issue(t *testing.T, template, parent *x509.Certificate, public *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
