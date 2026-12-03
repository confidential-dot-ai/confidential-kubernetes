package generation

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/kds"
	"github.com/google/go-tdx-guest/pcs"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

var (
	chipA     = [64]byte{0xb5, 0xf9}
	chipB     = [64]byte{0x0c}
	genoaTCB  = teetypes.SnpTcb{Bootloader: 10, Snp: 27, Microcode: 28}
	genoaMin  = MinTCB{Bootloader: 10, SNP: 27, Microcode: 28}
	genoaCRL  = vcekCRLURL("Genoa")
	milanCRL  = vcekCRLURL("Milan")
	vcekGenoa = vcekIdentity{family: "Genoa", chipID: chipA, tcb: genoaTCB}.url()
)

// validAMDGeneration enrolls one Genoa chip and holds an NVIDIA RIM.
func validAMDGeneration() Generation {
	return Generation{
		PreparedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		SNPMinTCB:  map[string]MinTCB{"Genoa": genoaMin},
		Objects: []Object{
			{URL: vcekGenoa, Body: []byte("vcek A")},
			unsignedObject(genoaCRL),
			unsignedObject(rimURL),
		},
	}
}

func amdFileOf(t *testing.T, change func(*Generation)) string {
	t.Helper()
	g := validAMDGeneration()
	change(&g)
	file, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return string(file)
}

func vcekObject(family string, chipID [64]byte, tcb teetypes.SnpTcb) Object {
	return Object{URL: vcekIdentity{family: family, chipID: chipID, tcb: tcb}.url(), Body: []byte("vcek")}
}

func TestAMDGenerationFileRoundTrip(t *testing.T) {
	file := amdFileOf(t, func(*Generation) {})
	floor := `"snp_min_tcb":{"Genoa":{"bootloader":10,"tee":0,"snp":27,"microcode":28}}`
	if !strings.Contains(string(file), floor) {
		t.Fatalf("generation file %s does not carry %s", file, floor)
	}
	wantURL := "https://kdsintf.amd.com/vcek/v1/Genoa/" + hex.EncodeToString(chipA[:]) + "?blSPL=10&teeSPL=00&snpSPL=27&ucodeSPL=28"
	if vcekGenoa != wantURL {
		t.Fatalf("VCEK URL %s, want %s", vcekGenoa, wantURL)
	}
	read, err := Parse([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if read.Platform() != teetypes.PlatformSNP {
		t.Fatalf("platform %s, want SNP", read.Platform())
	}
	enrolled := read.VCEKs()
	want := EnrolledVCEK{Family: "Genoa", ChipID: chipA, TCB: genoaTCB, DER: []byte("vcek A"), MinTCB: genoaTCB}
	if len(enrolled) != 1 || !equalEnrolled(enrolled[0], want) {
		t.Fatalf("enrolled %+v, want %+v", enrolled, want)
	}
	crl, err := read.VCEKCRL("Genoa")
	if err != nil || !bytes.Equal(crl, []byte{0x30, 0x00}) {
		t.Fatalf("Genoa CRL %x, %v", crl, err)
	}
	if _, err := read.VCEKCRL("Milan"); err == nil {
		t.Fatal("returned a Milan CRL the generation does not hold")
	}
}

func TestIntelGenerationIsTDX(t *testing.T) {
	read, err := Parse([]byte(fileOf(t, func(*Generation) {})))
	if err != nil {
		t.Fatal(err)
	}
	if read.Platform() != teetypes.PlatformTDX {
		t.Fatalf("platform %s, want TDX", read.Platform())
	}
}

func TestEnrolledVCEKAtReadsTheIdentityAURLNames(t *testing.T) {
	read, err := Parse([]byte(amdFileOf(t, func(*Generation) {})))
	if err != nil {
		t.Fatal(err)
	}
	reportedTCB := func(tcb teetypes.SnpTcb) kds.TCBVersion {
		version, err := kds.ComposeTCBParts(kds.TCBParts{BlSpl: tcb.Bootloader, TeeSpl: tcb.Tee, SnpSpl: tcb.Snp, UcodeSpl: tcb.Microcode})
		if err != nil {
			t.Fatal(err)
		}
		return version
	}
	goSEVGuestSpelling := kds.VCEKCertURL("Genoa", chipA[:], reportedTCB(genoaTCB))
	for _, address := range []string{vcekGenoa, goSEVGuestSpelling} {
		enrolled, err := read.EnrolledVCEKAt(address)
		if err != nil || enrolled.ChipID != chipA {
			t.Errorf("EnrolledVCEKAt(%s) = %+v, %v", address, enrolled, err)
		}
	}
	for name, address := range map[string]string{
		"another chip":         kds.VCEKCertURL("Genoa", chipB[:], reportedTCB(genoaTCB)),
		"another reported TCB": kds.VCEKCertURL("Genoa", chipA[:], reportedTCB(teetypes.SnpTcb{Bootloader: 10, Snp: 27, Microcode: 27})),
		"another family":       kds.VCEKCertURL("Milan", chipA[:], reportedTCB(genoaTCB)),
		"Turin":                kds.VCEKCertURL("Turin", chipA[:], reportedTCB(genoaTCB)),
		"the family's CRL":     genoaCRL,
		"an SPL above 255":     strings.Replace(vcekGenoa, "ucodeSPL=28", "ucodeSPL=284", 1),
		"a signed SPL":         strings.Replace(vcekGenoa, "ucodeSPL=28", "ucodeSPL=+28", 1),
		"an FMC SPL":           vcekGenoa + "&fmcSPL=01",
		"an uppercase chip ID": strings.Replace(vcekGenoa, hex.EncodeToString(chipA[:]), strings.ToUpper(hex.EncodeToString(chipA[:])), 1),
		"a VLEK URL":           strings.Replace(vcekGenoa, "/vcek/", "/vlek/", 1),
	} {
		if enrolled, err := read.EnrolledVCEKAt(address); err == nil {
			t.Errorf("returned %+v for %s", enrolled, name)
		}
	}
}

func TestParseAcceptsAMD(t *testing.T) {
	milanTCB := teetypes.SnpTcb{Bootloader: 4, Snp: 22, Microcode: 213}
	for name, file := range map[string]string{
		"one Genoa chip and an NVIDIA RIM": amdFileOf(t, func(*Generation) {}),
		"one Genoa chip alone":             amdFileOf(t, func(g *Generation) { g.Objects = g.Objects[:2] }),
		"two Genoa chips":                  amdFileOf(t, adding(vcekObject("Genoa", chipB, genoaTCB))),
		"a Genoa chip at two TCBs":         amdFileOf(t, adding(vcekObject("Genoa", chipA, teetypes.SnpTcb{Bootloader: 10, Snp: 27, Microcode: 27}))),
		"Milan and Genoa chips": amdFileOf(t, func(g *Generation) {
			g.SNPMinTCB["Milan"] = MinTCB{Bootloader: 4, SNP: 22, Microcode: 213}
			adding(vcekObject("Milan", chipB, milanTCB), unsignedObject(milanCRL))(g)
		}),
		"components at 0 and 255":     amdFileOf(t, func(g *Generation) { g.SNPMinTCB["Genoa"] = MinTCB{Microcode: 255} }),
		"a zero fraction of a second": replaced(t, amdFileOf(t, func(*Generation) {}), `"2026-12-01T10:00:00Z"`, `"2026-12-01T10:00:00.000Z"`, 1),
	} {
		if _, err := Parse([]byte(file)); err != nil {
			t.Errorf("refused a generation with %s: %v", name, err)
		}
	}
}

func TestParseRefusesAMD(t *testing.T) {
	valid := amdFileOf(t, func(*Generation) {})
	genoaFloor := `"Genoa":{"bootloader":10,"tee":0,"snp":27,"microcode":28}`
	withFloor := func(floor string) string { return replaced(t, valid, genoaFloor, floor, 1) }
	inJSON := strings.NewReplacer("&", `\u0026`).Replace
	withVCEKURL := func(address string) string { return replaced(t, valid, inJSON(vcekGenoa), inJSON(address), 1) }
	chipHex := hex.EncodeToString(chipA[:])
	for name, file := range map[string]string{
		"Intel and AMD objects": amdFileOf(t, adding(
			signedObject(tcbInfoURL), signedObject(pcs.QeIdentityURL()),
			signedObject(pcs.PckCrlURL("platform")), unsignedObject(rootCRLURL),
		)),
		"NVIDIA objects alone":                        amdFileOf(t, func(g *Generation) { g.SNPMinTCB = nil; g.Objects = g.Objects[2:] }),
		"a VCEK CRL and no VCEK":                      amdFileOf(t, removing(t, vcekGenoa)),
		"no snp_min_tcb":                              amdFileOf(t, func(g *Generation) { g.SNPMinTCB = nil }),
		"no VCEK CRL":                                 amdFileOf(t, removing(t, genoaCRL)),
		"a VCEK CRL of a family with no chip":         amdFileOf(t, adding(unsignedObject(milanCRL))),
		"a minimum TCB of a family with no chip":      amdFileOf(t, func(g *Generation) { g.SNPMinTCB["Milan"] = MinTCB{Bootloader: 1} }),
		"a Turin minimum TCB":                         amdFileOf(t, func(g *Generation) { g.SNPMinTCB["Turin"] = MinTCB{Bootloader: 1} }),
		"a VCEK of a family with no minimum TCB":      amdFileOf(t, adding(vcekObject("Milan", chipB, genoaTCB), unsignedObject(milanCRL))),
		"an all-zero minimum TCB":                     withFloor(`"Genoa":{"bootloader":0,"tee":0,"snp":0,"microcode":0}`),
		"a minimum TCB without microcode":             withFloor(`"Genoa":{"bootloader":10,"tee":0,"snp":27}`),
		"a null minimum TCB component":                withFloor(`"Genoa":{"bootloader":10,"tee":null,"snp":27,"microcode":28}`),
		"a minimum TCB with an FMC":                   withFloor(`"Genoa":{"bootloader":10,"tee":0,"snp":27,"microcode":28,"fmc":1}`),
		"a miscased minimum TCB component":            withFloor(`"Genoa":{"Bootloader":10,"tee":0,"snp":27,"microcode":28}`),
		"a minimum TCB component above 255":           withFloor(`"Genoa":{"bootloader":256,"tee":0,"snp":27,"microcode":28}`),
		"a negative minimum TCB component":            withFloor(`"Genoa":{"bootloader":-1,"tee":0,"snp":27,"microcode":28}`),
		"a fractional minimum TCB component":          withFloor(`"Genoa":{"bootloader":10.0,"tee":0,"snp":27,"microcode":28}`),
		"a minimum TCB component as a string":         withFloor(`"Genoa":{"bootloader":"10","tee":0,"snp":27,"microcode":28}`),
		"a family entry listed twice":                 withFloor(genoaFloor + `,` + genoaFloor),
		"a miscased family":                           withFloor(strings.Replace(genoaFloor, "Genoa", "genoa", 1)),
		"a minimum TCB that is not an object":         withFloor(`"Genoa":[10,0,27,28]`),
		"an SPL without padding":                      withVCEKURL(strings.Replace(vcekGenoa, "teeSPL=00", "teeSPL=0", 1)),
		"an SPL with extra padding":                   withVCEKURL(strings.Replace(vcekGenoa, "snpSPL=27", "snpSPL=027", 1)),
		"SPLs out of order":                           withVCEKURL(strings.Replace(vcekGenoa, "blSPL=10&teeSPL=00", "teeSPL=00&blSPL=10", 1)),
		"an FMC SPL":                                  withVCEKURL(vcekGenoa + "&fmcSPL=01"),
		"an uppercase chip ID":                        withVCEKURL(strings.Replace(vcekGenoa, chipHex, strings.ToUpper(chipHex), 1)),
		"a Turin-length chip ID":                      withVCEKURL(strings.Replace(vcekGenoa, chipHex, chipHex[:16], 1)),
		"a Turin VCEK":                                withVCEKURL(strings.Replace(vcekGenoa, "/Genoa/", "/Turin/", 1)),
		"a VLEK":                                      withVCEKURL(strings.Replace(vcekGenoa, "/vcek/", "/vlek/", 1)),
		"a VCEK listed twice":                         amdFileOf(t, adding(Object{URL: vcekGenoa, Body: []byte("vcek A again")})),
		"a VCEK CRL listed twice":                     amdFileOf(t, adding(unsignedObject(genoaCRL))),
		"an issuer chain on a VCEK":                   amdFileOf(t, changing(t, vcekGenoa, func(o *Object) { o.IssuerChain = issuerChainPEM })),
		"an issuer chain on a VCEK CRL":               amdFileOf(t, changing(t, genoaCRL, func(o *Object) { o.IssuerChain = issuerChainPEM })),
		"half a second":                               replaced(t, valid, `"2026-12-01T10:00:00Z"`, `"2026-12-01T10:00:00.5Z"`, 1),
		"a nanosecond":                                replaced(t, valid, `"2026-12-01T10:00:00Z"`, `"2026-12-01T10:00:00.000000001Z"`, 1),
		"an empty VCEK":                               amdFileOf(t, changing(t, vcekGenoa, func(o *Object) { o.Body = nil })),
		"snp_min_tcb on an Intel generation":          fileOf(t, func(g *Generation) { g.SNPMinTCB = map[string]MinTCB{"Genoa": genoaMin} }),
		"an empty snp_min_tcb on an Intel generation": replaced(t, fileOf(t, func(*Generation) {}), `"objects"`, `"snp_min_tcb":{},"objects"`, 1),
	} {
		if _, err := Parse([]byte(file)); err == nil {
			t.Errorf("accepted a generation with %s", name)
		}
	}
}

func equalEnrolled(a, b EnrolledVCEK) bool {
	return a.Family == b.Family && a.ChipID == b.ChipID && a.TCB == b.TCB && a.MinTCB == b.MinTCB && bytes.Equal(a.DER, b.DER)
}
