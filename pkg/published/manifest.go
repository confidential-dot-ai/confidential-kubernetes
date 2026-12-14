package published

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
)

// LoadTAImagesFromManifest reads a confidential-os-builder image manifest
// (ta-manifest.json), optionally verifies its SHA-256 digest (accepting bare
// 64-char hex or "sha256:<hex>"), and converts it into the
// refvalues.ReferenceValues format accepted by AcceptedImages.
//
// When family is teetypes.FamilyUnknown (empty), the manifest's single TEE
// family is used automatically; if the manifest carries builds for multiple
// platforms, family must be specified.
func LoadTAImagesFromManifest(manifestPath string, expectedDigest string, family teetypes.Family) (refvalues.ReferenceValues, error) {
	parsePath := manifestPath
	if expectedDigest != "" {
		want, err := parseSHA256Digest(expectedDigest)
		if err != nil {
			return refvalues.ReferenceValues{}, fmt.Errorf("expected digest: %w", err)
		}
		data, err := os.ReadFile(manifestPath)
		if err != nil {
			return refvalues.ReferenceValues{}, fmt.Errorf("read image manifest %s: %w", manifestPath, err)
		}
		got := sha256.Sum256(data)
		if !bytes.Equal(got[:], want) {
			return refvalues.ReferenceValues{}, fmt.Errorf("image manifest %s digest mismatch: got %x, want %x", manifestPath, got, want)
		}
		tmp, err := os.CreateTemp("", "c8s-ta-manifest-*.json")
		if err != nil {
			return refvalues.ReferenceValues{}, err
		}
		tmpPath := tmp.Name()
		defer func() { _ = os.Remove(tmpPath) }()
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			return refvalues.ReferenceValues{}, err
		}
		if err := tmp.Close(); err != nil {
			return refvalues.ReferenceValues{}, err
		}
		parsePath = tmpPath
	}

	families, err := runtimemeasure.ManifestFamilies(parsePath)
	if err != nil {
		return refvalues.ReferenceValues{}, fmt.Errorf("read image manifest %s: %w", manifestPath, err)
	}
	if len(families) == 0 {
		return refvalues.ReferenceValues{}, fmt.Errorf("image manifest %s names no TEE platform", manifestPath)
	}
	if len(families) == 1 {
		if family != teetypes.FamilyUnknown && family != families[0] {
			return refvalues.ReferenceValues{}, fmt.Errorf("requested TEE %s, but image manifest %s is built for %s", family, manifestPath, families[0])
		}
		family = families[0]
	} else if family == teetypes.FamilyUnknown {
		return refvalues.ReferenceValues{}, fmt.Errorf("image manifest %s is built for multiple platforms; specify the TEE family", manifestPath)
	}

	images, err := refvalues.FromImageManifest(parsePath, "ta", family)
	if err != nil {
		return refvalues.ReferenceValues{}, fmt.Errorf("derive TA images from %s: %w", manifestPath, err)
	}
	if len(images) == 0 {
		return refvalues.ReferenceValues{}, fmt.Errorf("image manifest %s produced no Trust Authority images", manifestPath)
	}
	return refvalues.ReferenceValues{Family: family, Images: images}, nil
}

func parseSHA256Digest(s string) ([]byte, error) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(s), "sha256:")
	d, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%q is not hex: %w", s, err)
	}
	if len(d) != sha256.Size {
		return nil, fmt.Errorf("%q is %d bytes, want %d (SHA-256)", s, len(d), sha256.Size)
	}
	return d, nil
}
