package launchbinding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/initdata"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// collateral is what an attestation-api verifies with: in site mode the
// generation file of the given SHA-256 and nothing else, in stock mode the
// vendors' services.
type collateral struct {
	Mode       string `json:"mode"`
	Generation string `json:"generation"`
}

const (
	siteMode  = "site"
	stockMode = "stock"
)

// VerifierGenerationFile is where a guest's attestation-api loads its
// generation from, once, when it starts.
const VerifierGenerationFile = "/run/attestation-api/generation.json"

// StageVerifierGeneration writes the generation launchFile carries to path,
// which must not exist. It writes nothing for a connected cluster's launch file.
//
// INVARIANT: launchFile is not proven here. CheckVerifierCollateral holds the
// attestation-api to the proven launch file before the guest serves.
func StageVerifierGeneration(launchFile []byte, path string) error {
	launchGeneration, err := initdata.LaunchGeneration(launchFile)
	if err != nil {
		return err
	}
	if isConnected := launchGeneration == nil; isConnected {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return fileutil.WriteNew(path, launchGeneration, 0o444)
}

// CheckVerifierCollateral requires the attestation-api to verify with the
// generation launchFile carries, or in stock mode when it carries none.
//
// INVARIANT: a guest serves only after this passes on its proven launch file,
// so the cluster's launch file alone decides what the guest verifies with.
func CheckVerifierCollateral(ctx context.Context, attestationAPIURL string, launchFile []byte) error {
	launchGeneration, err := initdata.LaunchGeneration(launchFile)
	if err != nil {
		return err
	}
	reported, err := reportedCollateral(ctx, attestationAPIURL)
	if err != nil {
		return err
	}
	if required := collateralOf(launchGeneration); reported != required {
		return fmt.Errorf("the attestation-api at %s runs in mode %q on generation %q, and the launch file requires mode %q on generation %q",
			attestationAPIURL, reported.Mode, reported.Generation, required.Mode, required.Generation)
	}
	return nil
}

func collateralOf(launchGeneration []byte) collateral {
	if launchGeneration == nil {
		return collateral{Mode: stockMode}
	}
	digest := sha256.Sum256(launchGeneration)
	return collateral{
		Mode:       siteMode,
		Generation: hex.EncodeToString(digest[:]),
	}
}

const maxHealthBytes = 64 << 10

func reportedCollateral(ctx context.Context, attestationAPIURL string) (collateral, error) {
	ctx, cancel := context.WithTimeout(ctx, selfReportTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(attestationAPIURL, "/")+"/health", nil)
	if err != nil {
		return collateral{}, err
	}
	response, err := armtls.NewDirectHTTPClient(selfReportTimeout).Do(request)
	if err != nil {
		return collateral{}, fmt.Errorf("read the attestation-api's health: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return collateral{}, fmt.Errorf("the attestation-api's health answered %s", response.Status)
	}
	body, err := readutil.ReadAll(response.Body, maxHealthBytes)
	if err != nil {
		return collateral{}, fmt.Errorf("read the attestation-api's health: %w", err)
	}
	var health struct {
		Status string `json:"status"`
		collateral
	}
	if err := json.Unmarshal(body, &health); err != nil {
		return collateral{}, fmt.Errorf("decode the attestation-api's health: %w", err)
	}
	if health.Status != "ok" {
		return collateral{}, fmt.Errorf("the attestation-api's health is %q", health.Status)
	}
	// An attestation-api built before site mode reports no mode.
	if health.Mode == "" {
		health.Mode = stockMode
	}
	return health.collateral, nil
}
