package worker

import (
	"context"
	"errors"
	"fmt"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nodeservices"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// detectPlatform asks this node's attestation-api which platform it detects,
// the one its evidence carries.
// INVARIANT: the answer is not a trust input; admission and clients decide on
// the platform of verified evidence.
func detectPlatform(ctx context.Context, attestationAPIURL string) (string, error) {
	health, err := armtls.NewAttestationClient(attestationAPIURL).Health(ctx)
	if err != nil {
		return "", fmt.Errorf("ask the attestation-api for this node's platform: %w", err)
	}
	if health.Status != "ok" {
		return "", fmt.Errorf("the attestation-api is not ready: status %q, want ok", health.Status)
	}
	if health.Platform == nil {
		return "", errors.New("the attestation-api reports no platform")
	}
	return nodeservices.NodePlatform(*health.Platform)
}

// platformInput is this node's FloorInputs.Platform: empty for an image whose
// floor has its platform, else the one this node's attestation-api detects.
func platformInput(ctx context.Context, rootDir, attestationAPIURL string) (string, error) {
	baked, err := nodeservices.FloorHasPlatform(rootDir)
	if err != nil {
		return "", err
	}
	if baked {
		return "", nil
	}
	return detectPlatform(ctx, attestationAPIURL)
}
