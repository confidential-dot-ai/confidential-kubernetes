package localverify

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
)

// genoaEvidence is the fixture chip's evidence at TCB 10.0.27.27, carrying
// its own VCEK beside the report.
func genoaEvidence(t *testing.T) snp.SnpEvidence {
	t.Helper()
	var envelope struct {
		Evidence snp.SnpEvidence `json:"evidence"`
	}
	if err := json.Unmarshal(readFixture(t, "testdata/snp-evidence-genoa.json"), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Evidence.CertChain == nil || envelope.Evidence.CertChain.Vcek == "" {
		t.Fatal("the fixture evidence carries no VCEK")
	}
	return envelope.Evidence
}

func reportOnly(evidence snp.SnpEvidence) snp.SnpEvidence {
	evidence.CertChain = nil
	return evidence
}

func encodeEvidence(t *testing.T, evidence snp.SnpEvidence) json.RawMessage {
	t.Helper()
	encoded, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func sourceOfAMD(t *testing.T, g generation.Generation) CollateralSource {
	t.Helper()
	file, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	source, err := SourceOf(file)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestSourceOfAnAMDGenerationVerifiesSNPEvidenceFromItAlone(t *testing.T) {
	source := sourceOfAMD(t, genoaGeneration(t))
	evidence := genoaEvidence(t)
	for name, sent := range map[string]json.RawMessage{
		"a report alone":                encodeEvidence(t, reportOnly(evidence)),
		"a report and a VCEK":           encodeEvidence(t, evidence),
		"a report and a malformed VCEK": json.RawMessage(`{"attestation_report":"` + evidence.AttestationReport + `","cert_chain":{"vcek":12}}`),
	} {
		result, currentUntil, err := source.Verify(t.Context(), string(teetypes.PlatformSNP), sent, Params{})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !result.SignatureValid || currentUntil != nil {
			t.Errorf("%s: signature valid %t, current until %v; want a valid signature and no Intel expiry", name, result.SignatureValid, currentUntil)
		}
	}
}

func TestAnOfflineSNPVerdictIgnoresTheVCEKSentWithTheReport(t *testing.T) {
	enrollsAnotherTCB := genoaGeneration(t)
	enrollsAnotherTCB.Objects = slices.DeleteFunc(enrollsAnotherTCB.Objects, func(o generation.Object) bool {
		return o.URL == vcekURL(fixtureChip(t), tcb27)
	})
	source := sourceOfAMD(t, enrollsAnotherTCB)
	evidence := genoaEvidence(t)
	for name, sent := range map[string]snp.SnpEvidence{
		"a report alone":                  reportOnly(evidence),
		"a report and its own valid VCEK": evidence,
	} {
		if _, _, err := source.Verify(t.Context(), string(teetypes.PlatformSNP), encodeEvidence(t, sent), Params{}); err == nil {
			t.Errorf("%s: passed a report at a TCB the generation does not enroll", name)
		}
	}
}

func TestAnOfflineSNPSourceRefusesOtherPlatforms(t *testing.T) {
	source := sourceOfAMD(t, genoaGeneration(t))
	evidence := encodeEvidence(t, genoaEvidence(t))
	for _, platform := range []teetypes.PlatformType{teetypes.PlatformTDX, teetypes.PlatformAzSNP, teetypes.PlatformGcpSNP} {
		_, _, err := source.Verify(t.Context(), string(platform), evidence, Params{})
		if err == nil || !strings.Contains(err.Error(), "verifies bare-metal SNP evidence only") {
			t.Errorf("%s: %v, want a refusal of the platform", platform, err)
		}
	}
}

func TestSourceOfRefusesAnAMDGenerationWhoseObjectsDoNotCheck(t *testing.T) {
	g := genoaGeneration(t)
	crl := objectAt(t, &g, genoaCRLURL)
	crl.Body = flipLastByte(crl.Body)
	file, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SourceOf(file); err == nil {
		t.Fatal("selected a source whose Genoa CRL is not signed by AMD")
	}
}
