package localverify

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
)

// SNP report offsets (AMD SEV-SNP ABI, Table 22).
const (
	reportDataOffset  = 0x50
	measurementOffset = 0x90
	signerInfoOffset  = 0x48
	chipIDOffset      = 0x1a0
	signatureOffset   = 0x2a0
)

// genoaReport is the fixture chip's report at TCB 10.0.27.27.
func genoaReport(t *testing.T) []byte {
	t.Helper()
	var envelope struct {
		Evidence struct {
			AttestationReport string `json:"attestation_report"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(readFixture(t, "testdata/snp-evidence-genoa.json"), &envelope); err != nil {
		t.Fatal(err)
	}
	report, err := base64.StdEncoding.DecodeString(envelope.Evidence.AttestationReport)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// parsedGeneration parses g and checks its AMD objects.
func parsedGeneration(t *testing.T, g generation.Generation) CheckedAMDGeneration {
	t.Helper()
	checked, err := CheckAMDGeneration(parseOnly(t, g))
	if err != nil {
		t.Fatal(err)
	}
	return checked
}

// uncheckedGeneration parses g and leaves its AMD objects unchecked, to reach
// the checks a report meets after CheckAMDGeneration.
func uncheckedGeneration(t *testing.T, g generation.Generation) CheckedAMDGeneration {
	t.Helper()
	return CheckedAMDGeneration{generation: parseOnly(t, g)}
}

func parseOnly(t *testing.T, g generation.Generation) *generation.Generation {
	t.Helper()
	file, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := generation.Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func withMinTCB(t *testing.T, minimum generation.MinTCB) CheckedAMDGeneration {
	t.Helper()
	g := genoaGeneration(t)
	g.SNPMinTCB["Genoa"] = minimum
	return uncheckedGeneration(t, g)
}

func TestVerifySiteSNPReportPassesAnEnrolledReport(t *testing.T) {
	report := genoaReport(t)
	p := Params{Measurements: [][]byte{report[measurementOffset : measurementOffset+48]}}
	p.ExpectedReportData = report[reportDataOffset : reportDataOffset+64]
	result, err := VerifySiteSNPReport(t.Context(), report, parsedGeneration(t, genoaGeneration(t)), p)
	if err != nil {
		t.Fatal(err)
	}
	if !result.SignatureValid {
		t.Fatal("verdict without a valid signature")
	}
}

func TestVerifySiteSNPReportJudgesAtThePreparationTime(t *testing.T) {
	g := genoaGeneration(t)
	g.PreparedAt = vcekNotBefore.Add(-time.Second)
	if _, err := VerifySiteSNPReport(t.Context(), genoaReport(t), uncheckedGeneration(t, g), Params{}); err == nil {
		t.Fatal("passed a report at a preparation time before its VCEK was valid")
	}
}

func TestVerifySiteSNPReportRequiresTheExactEnrolledChipAndTCB(t *testing.T) {
	chip := fixtureChip(t)
	onlyTCB28 := genoaGeneration(t)
	onlyTCB28.Objects = onlyTCB28.Objects[1:]
	otherChipOnly := genoaGeneration(t)
	otherChipOnly.Objects[0].URL = vcekURL(otherChip, tcb27)
	for name, g := range map[string]generation.Generation{
		"the chip at another reported TCB": onlyTCB28,
		"another chip":                     otherChipOnly,
	} {
		_, err := VerifySiteSNPReport(t.Context(), genoaReport(t), uncheckedGeneration(t, g), Params{})
		if err == nil {
			t.Errorf("passed a report whose chip and TCB the generation enrolls only for %s", name)
		}
		if errors.Is(err, snp.ErrCollateralUnavailable) {
			t.Errorf("%s: %v reads as unavailable collateral, not a verdict", name, err)
		}
	}
	if _, err := parseOnly(t, genoaGeneration(t)).EnrolledVCEKAt(vcekURL(chip, tcb27)); err != nil {
		t.Fatal(err)
	}
}

func TestVerifySiteSNPReportHoldsTheReportToTheStricterMinimum(t *testing.T) {
	report := genoaReport(t)
	atReported := generation.MinTCB{Bootloader: 10, SNP: 27, Microcode: 27}
	if _, err := VerifySiteSNPReport(t.Context(), report, withMinTCB(t, atReported), Params{}); err != nil {
		t.Fatalf("refused a report at the site minimum: %v", err)
	}
	for name, minimum := range map[string]generation.MinTCB{
		"bootloader": {Bootloader: 11, SNP: 27, Microcode: 27},
		"tee":        {Bootloader: 10, TEE: 1, SNP: 27, Microcode: 27},
		"snp":        {Bootloader: 10, SNP: 28, Microcode: 27},
		"microcode":  {Bootloader: 10, SNP: 27, Microcode: 28},
	} {
		g := genoaGeneration(t)
		g.SNPMinTCB["Genoa"] = minimum
		g.Objects = g.Objects[:1]
		g.Objects = append(g.Objects, generation.Object{URL: genoaCRLURL, Body: readFixture(t, genoaCRLFixture)})
		if _, err := VerifySiteSNPReport(t.Context(), report, uncheckedGeneration(t, g), Params{}); err == nil {
			t.Errorf("passed a report one below the site minimum %s", name)
		}
	}
	stronger := Params{}
	stronger.MinTCB = &teetypes.SnpTcb{Microcode: 28}
	if _, err := VerifySiteSNPReport(t.Context(), report, withMinTCB(t, atReported), stronger); err == nil {
		t.Error("passed a report below a stronger requested minimum")
	}
	weaker := Params{}
	weaker.MinTCB = &teetypes.SnpTcb{}
	aboveReported := generation.MinTCB{Bootloader: 10, SNP: 27, Microcode: 28}
	g := genoaGeneration(t)
	g.SNPMinTCB["Genoa"] = aboveReported
	g.Objects = append(g.Objects[:1], generation.Object{URL: genoaCRLURL, Body: readFixture(t, genoaCRLFixture)})
	if _, err := VerifySiteSNPReport(t.Context(), report, uncheckedGeneration(t, g), weaker); err == nil {
		t.Error("a weaker requested minimum passed a report below the site minimum")
	}
}

func TestVerifySiteSNPReportRefuses(t *testing.T) {
	enrolled := parsedGeneration(t, genoaGeneration(t))
	report := genoaReport(t)
	tampered := func(change func([]byte)) []byte {
		changed := append([]byte(nil), report...)
		change(changed)
		return changed
	}
	otherMeasurement := make([]byte, 48)
	for name, tc := range map[string]struct {
		report []byte
		params func(*Params)
	}{
		"another challenge":            {report: report, params: func(p *Params) { p.ExpectedReportData = make([]byte, 64) }},
		"another launch measurement":   {report: report, params: func(p *Params) { p.Measurements = [][]byte{otherMeasurement} }},
		"another pinned launch digest": {report: report, params: func(p *Params) { p.ExpectedLaunchDigest = otherMeasurement }},
		"a request that allows debug":  {report: report, params: func(p *Params) { p.AllowDebug = true }},
		"a bad signature":              {report: tampered(func(r []byte) { r[signatureOffset] ^= 1 }), params: func(*Params) {}},
		"a changed report body":        {report: tampered(func(r []byte) { r[reportDataOffset] ^= 1 }), params: func(*Params) {}},
		"report version 2":             {report: tampered(func(r []byte) { binary.LittleEndian.PutUint32(r, 2) }), params: func(*Params) {}},
		"a VLEK signature":             {report: tampered(func(r []byte) { r[signerInfoOffset] |= 1 << 2 }), params: func(*Params) {}},
		"a masked chip ID":             {report: tampered(func(r []byte) { clear(r[chipIDOffset : chipIDOffset+64]) }), params: func(*Params) {}},
	} {
		p := Params{}
		tc.params(&p)
		if _, err := VerifySiteSNPReport(t.Context(), tc.report, enrolled, p); err == nil {
			t.Errorf("passed a report with %s", name)
		}
	}
}

func TestRequireTCBsAtLeastChecksEachTCB(t *testing.T) {
	minimum := teetypes.SnpTcb{Bootloader: 10, Snp: 27, Microcode: 27}
	claimsWith := func(reported, committed, launch teetypes.SnpTcb) *teetypes.VerificationResult {
		return &teetypes.VerificationResult{Claims: teetypes.Claims{
			TCB: teetypes.TcbInfo{Bootloader: &reported.Bootloader, Tee: &reported.Tee, Snp: &reported.Snp, Microcode: &reported.Microcode},
			PlatformData: map[string]any{
				"committed_tcb": committed,
				"launch_tcb":    launch,
			},
		}}
	}
	if err := requireTCBsAtLeast(claimsWith(minimum, minimum, minimum), minimum); err != nil {
		t.Fatalf("refused TCBs equal to the minimum: %v", err)
	}
	below := minimum
	below.Microcode--
	for name, result := range map[string]*teetypes.VerificationResult{
		"reported":  claimsWith(below, minimum, minimum),
		"committed": claimsWith(minimum, below, minimum),
		"launch":    claimsWith(minimum, minimum, below),
	} {
		err := requireTCBsAtLeast(result, minimum)
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("a %s TCB below the minimum: %v", name, err)
		}
	}
	missing := claimsWith(minimum, minimum, minimum)
	delete(missing.Claims.PlatformData, "launch_tcb")
	asMap := claimsWith(minimum, minimum, minimum)
	asMap.Claims.PlatformData["committed_tcb"] = map[string]any{"bootloader": 10, "tee": 0, "snp": 27, "microcode": 27}
	for name, result := range map[string]*teetypes.VerificationResult{
		"without a launch TCB":     missing,
		"with a committed TCB map": asMap,
	} {
		if err := requireTCBsAtLeast(result, minimum); err == nil {
			t.Errorf("passed claims %s", name)
		}
	}
}

func TestRefuseMigrationAgentRequiresThePolicyToForbidOne(t *testing.T) {
	withPolicy := func(policy map[string]any) *teetypes.VerificationResult {
		return &teetypes.VerificationResult{Claims: teetypes.Claims{PlatformData: map[string]any{"policy": policy}}}
	}
	if err := refuseMigrationAgent(withPolicy(map[string]any{"migrate_ma": false})); err != nil {
		t.Fatalf("refused a guest whose policy forbids a migration agent: %v", err)
	}
	for name, result := range map[string]*teetypes.VerificationResult{
		"allows one":       withPolicy(map[string]any{"migrate_ma": true}),
		"does not say":     withPolicy(map[string]any{}),
		"is not a mapping": {Claims: teetypes.Claims{PlatformData: map[string]any{"policy": "0x30000"}}},
	} {
		if err := refuseMigrationAgent(result); err == nil {
			t.Errorf("accepted a guest whose policy %s", name)
		}
	}
}
