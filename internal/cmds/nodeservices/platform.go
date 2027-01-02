package nodeservices

import (
	"fmt"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// NodePlatform returns reported when it is exactly tdx or snp, the platforms a
// c8s node runs on.
func NodePlatform(reported teetypes.PlatformType) (string, error) {
	if reported == teetypes.PlatformTDX || reported == teetypes.PlatformSNP {
		return string(reported), nil
	}
	return "", fmt.Errorf("the attestation-api reports platform %q, want tdx or snp", reported)
}
