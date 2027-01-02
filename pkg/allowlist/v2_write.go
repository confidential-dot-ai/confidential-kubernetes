package allowlist

import (
	"fmt"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// CanonicalV2 returns the RFC 8785 bytes of a c8s.allowlist/v2 document once ParseV2 accepts them.
// It keeps each member the author wrote, an explicit deny policy included.
func CanonicalV2(raw []byte) ([]byte, error) {
	if len(raw) > MaxV2Bytes {
		return nil, fmt.Errorf("allowlist v2: %w", jcs.ErrTooLarge)
	}
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("allowlist v2: %w", err)
	}
	if _, err := ParseV2(canonical); err != nil {
		return nil, err
	}
	return canonical, nil
}
