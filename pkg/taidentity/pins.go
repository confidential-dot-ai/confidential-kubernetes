package taidentity

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/initdata"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// ErrPinUnbound marks a pin set that does not name one Trust Authority VM.
var ErrPinUnbound = errors.New("is not one Trust Authority VM's identity")

// CheckPins requires every image to pin its family's guest registers and
// bind the same Trust Authority launch file. The launch binding identifies the cluster;
// an image alone does not, and neither does an initdata document no Trust
// Authority starts from.
func CheckPins(values refvalues.ReferenceValues) error {
	if values.Empty() {
		return fmt.Errorf("%w: it pins no image, so nothing tells this cluster's Trust Authority from any other attested TEE", ErrPinUnbound)
	}
	if err := armtls.RequireImageRegisters(values.Family, values.Images); err != nil {
		return fmt.Errorf("%w: %w", ErrPinUnbound, err)
	}
	file := values.Images[0].LaunchFile
	for _, image := range values.Images {
		if len(image.LaunchFile) == 0 {
			return fmt.Errorf("%w: entry %q binds no launch file, and a Trust Authority is pinned to the configuration it runs on", ErrPinUnbound, image.Name)
		}
		if !bytes.Equal(image.LaunchFile, file) {
			return fmt.Errorf("%w: entry %q binds another configuration, and one pin names one Trust Authority", ErrPinUnbound, image.Name)
		}
		if image.LaunchFileInInitData && !pinsUntouchedRTMR3(image) {
			return fmt.Errorf("%w: entry %q reads its launch file from MRCONFIGID without pinning RTMR[3] to all zero, and a Trust Authority starts from MRCONFIGID only beside an untouched RTMR[3]", ErrPinUnbound, image.Name)
		}
	}
	// An initdata document no Trust Authority starts from pins none.
	if err := initdata.CheckTrustAuthority(file, values.Family); err != nil {
		return fmt.Errorf("%w: its launch file: %w", ErrPinUnbound, err)
	}
	return nil
}

// pinsUntouchedRTMR3 reports whether image pins RTMR[3] to all zero. A pin
// that reads the launch file from MRCONFIGID leaves the register unread
// otherwise, and a guest whose RTMR[3] holds another file's seed runs that
// file whatever MRCONFIGID holds.
func pinsUntouchedRTMR3(image remote.ImagePin) bool {
	register, pinned := image.Registers[3]
	return pinned && len(register) > 0 && bytes.Equal(register, make([]byte, len(register)))
}
