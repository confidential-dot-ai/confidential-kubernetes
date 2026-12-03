package cmdsutil

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/pflag"

	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/initdata"
)

// BindCollateral registers --collateral, the generation file of an offline
// cluster whose pins name no Trust Authority.
func BindCollateral(flags *pflag.FlagSet, path *string) {
	flags.Func(
		"collateral",
		"generation file of the offline cluster the target runs in, for pins that name no Trust Authority: evidence is verified from its objects alone, judged at its preparation time; TDX must be UpToDate and an SEV-SNP report must come from a chip and TCB it enrolls. A Trust Authority pin carries its cluster's generation and needs no flag",
		func(value string) error {
			if strings.TrimSpace(value) == "" {
				return errors.New("--collateral requires a generation file")
			}
			*path = value
			return nil
		},
	)
}

// ClusterGeneration returns the generation file a command verifies its
// target with: nil for a target in a connected cluster.
//
// INVARIANT: a pinned Trust Authority launch file decides, and collateralFile
// (--collateral) decides only for pins that name no Trust Authority.
func ClusterGeneration(pins refvalues.ReferenceValues, collateralFile string) ([]byte, error) {
	trustAuthorities := trustAuthorityImages(pins)
	if len(trustAuthorities) == 0 {
		return namedGeneration(collateralFile)
	}
	pinned, err := pinnedGeneration(trustAuthorities)
	if err != nil {
		return nil, fmt.Errorf("--image-policy-file: %w", err)
	}
	named, err := namedGeneration(collateralFile)
	if err != nil {
		return nil, err
	}
	if named != nil && !bytes.Equal(named, pinned) {
		return nil, errors.New("--collateral names a generation the pinned Trust Authority launch file does not carry")
	}
	return pinned, nil
}

// namedGeneration reads the generation file --collateral names: nil when the flag is unset.
func namedGeneration(collateralFile string) ([]byte, error) {
	if collateralFile == "" {
		return nil, nil
	}
	file, err := generation.ReadFile(collateralFile)
	if err != nil {
		return nil, fmt.Errorf("--collateral: %w", err)
	}
	if _, err := generation.Parse(file); err != nil {
		return nil, fmt.Errorf("--collateral %s: %w", collateralFile, err)
	}
	return file, nil
}

// pinnedGeneration returns the generation file every one of the Trust
// Authority launch files carries: nil when they are a connected cluster's.
func pinnedGeneration(trustAuthorities []remote.ImagePin) ([]byte, error) {
	first := trustAuthorities[0]
	pinned, err := initdata.LaunchGeneration(first.LaunchFile)
	if err != nil {
		return nil, fmt.Errorf("entry %q: %w", first.Name, err)
	}
	for _, other := range trustAuthorities[1:] {
		carried, err := initdata.LaunchGeneration(other.LaunchFile)
		if err != nil {
			return nil, fmt.Errorf("entry %q: %w", other.Name, err)
		}
		if !bytes.Equal(carried, pinned) {
			return nil, fmt.Errorf("entry %q: its launch file does not carry the generation that entry %q carries", other.Name, first.Name)
		}
	}
	return pinned, nil
}

// trustAuthorityImages are the images whose launch file a Trust Authority starts from.
func trustAuthorityImages(pins refvalues.ReferenceValues) []remote.ImagePin {
	var images []remote.ImagePin
	for _, image := range pins.Images {
		if initdata.CheckTrustAuthority(image.LaunchFile, pins.Family) == nil {
			images = append(images, image)
		}
	}
	return images
}
