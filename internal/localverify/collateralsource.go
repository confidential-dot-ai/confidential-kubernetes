package localverify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
)

// CollateralSource is where a verification takes vendor collateral from and
// the time it judges at. A command selects one and verifies everything with it.
type CollateralSource interface {
	// Verify also returns when the Intel objects behind a TDX status stop being current.
	Verify(ctx context.Context, platform string, evidence json.RawMessage, p Params) (*teetypes.VerificationResult, *time.Time, error)
}

// SourceOf selects the collateral source of a cluster from the generation
// file its launch file carries: nil for a connected cluster. An AMD
// generation's objects are checked here, before any evidence is verified.
func SourceOf(generationFile []byte) (CollateralSource, error) {
	if generationFile == nil {
		return Vendors{}, nil
	}
	parsed, err := generation.Parse(generationFile)
	if err != nil {
		return nil, fmt.Errorf("generation file: %w", err)
	}
	switch platform := parsed.Platform(); platform {
	case teetypes.PlatformSNP:
		checked, err := CheckAMDGeneration(parsed)
		if err != nil {
			return nil, fmt.Errorf("generation file: %w", err)
		}
		return offlineSNP{generation: checked}, nil
	case teetypes.PlatformTDX:
		return offlineTDX{generation: parsed}, nil
	default:
		return nil, fmt.Errorf("generation file: no offline verifier for %s", platform)
	}
}

// Vendors is the collateral source of a connected cluster: the vendors'
// services, judged at the current time.
type Vendors struct{}

func (Vendors) Verify(ctx context.Context, platform string, evidence json.RawMessage, p Params) (*teetypes.VerificationResult, *time.Time, error) {
	return VerifyWithCollateralExpiry(ctx, platform, evidence, p)
}

// offlineTDX is the collateral source of an offline cluster on TDX: the Intel
// objects of its generation, judged at the generation's preparation time.
type offlineTDX struct {
	generation *generation.Generation
}

// INVARIANT: an offline verdict reads the generation alone: TDX evidence,
// an UpToDate status, at the generation's preparation time.
func (o offlineTDX) Verify(ctx context.Context, platform string, evidence json.RawMessage, p Params) (*teetypes.VerificationResult, *time.Time, error) {
	if teetypes.NormalizePlatform(platform) != teetypes.PlatformTDX {
		return nil, nil, fmt.Errorf("an offline cluster verifies TDX evidence only, received %q", platform)
	}
	if err := refuseWeakerThanUpToDate(p.TDXTCBStatuses); err != nil {
		return nil, nil, err
	}
	p.TDXTCBStatuses = []teetypes.TdxTcbStatus{teetypes.TdxUpToDate}
	envelope := teetypes.AttestationEvidence{
		Platform: teetypes.PlatformTDX,
		Evidence: evidence,
	}
	result, currentUntil, err := verifyTDXStatus(ctx, envelope, p, o.generation, o.generation.PreparedAt)
	if notInGeneration, ok := errors.AsType[*CollateralError](err); ok {
		// A generation never gains an object, so a missing one is a verdict.
		return nil, nil, notInGeneration.Err
	}
	return result, currentUntil, err
}

// refuseWeakerThanUpToDate refuses a caller that would accept another status.
func refuseWeakerThanUpToDate(statuses []teetypes.TdxTcbStatus) error {
	for _, status := range statuses {
		if status != teetypes.TdxUpToDate {
			return fmt.Errorf("an offline cluster requires an UpToDate TCB, cannot accept %s", status)
		}
	}
	return nil
}

// offlineSNP is the collateral source of an offline cluster on SEV-SNP: the
// VCEKs its generation enrolls, judged at the generation's preparation time.
type offlineSNP struct {
	generation CheckedAMDGeneration
}

// INVARIANT: an offline SNP verdict reads the generation alone: bare-metal SNP
// evidence whose report verifies with an enrolled VCEK. A VCEK in the evidence
// is ignored.
func (o offlineSNP) Verify(ctx context.Context, platform string, evidence json.RawMessage, p Params) (*teetypes.VerificationResult, *time.Time, error) {
	if teetypes.NormalizePlatform(platform) != teetypes.PlatformSNP {
		return nil, nil, fmt.Errorf("an offline cluster on SEV-SNP verifies bare-metal SNP evidence only, received %q", platform)
	}
	report, err := reportOf(evidence)
	if err != nil {
		return nil, nil, err
	}
	result, err := VerifySiteSNPReport(ctx, report, o.generation, p)
	return result, nil, err
}

// reportOf is the raw report of bare-metal SNP evidence.
func reportOf(evidence json.RawMessage) ([]byte, error) {
	var envelope struct {
		AttestationReport string `json:"attestation_report"`
	}
	if err := json.Unmarshal(evidence, &envelope); err != nil {
		return nil, fmt.Errorf("decode SNP evidence: %w", err)
	}
	report, err := base64.StdEncoding.DecodeString(envelope.AttestationReport)
	if err != nil {
		return nil, fmt.Errorf("decode SNP evidence: attestation_report: %w", err)
	}
	return report, nil
}
