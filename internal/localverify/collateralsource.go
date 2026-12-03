package localverify

import (
	"context"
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
// file its launch file carries: nil for a connected cluster.
func SourceOf(generationFile []byte) (CollateralSource, error) {
	if generationFile == nil {
		return Vendors{}, nil
	}
	parsed, err := generation.Parse(generationFile)
	if err != nil {
		return nil, fmt.Errorf("generation file: %w", err)
	}
	return offline{generation: parsed}, nil
}

// Vendors is the collateral source of a connected cluster: the vendors'
// services, judged at the current time.
type Vendors struct{}

func (Vendors) Verify(ctx context.Context, platform string, evidence json.RawMessage, p Params) (*teetypes.VerificationResult, *time.Time, error) {
	return VerifyWithCollateralExpiry(ctx, platform, evidence, p)
}

// offline is the collateral source of an offline cluster: the objects of its
// generation, judged at the generation's preparation time.
type offline struct {
	generation *generation.Generation
}

// INVARIANT: an offline verdict reads the generation alone: TDX evidence,
// an UpToDate status, at the generation's preparation time.
func (o offline) Verify(ctx context.Context, platform string, evidence json.RawMessage, p Params) (*teetypes.VerificationResult, *time.Time, error) {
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
