package localverify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/google/go-tdx-guest/verify/trust"

	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// VerifyEnrolledTDXQuote requires an UpToDate Intel verdict on a raw TDX
// quote, from the objects getter answers with, judged at the given time.
func VerifyEnrolledTDXQuote(ctx context.Context, quote []byte, getter trust.HTTPSGetter, at time.Time) error {
	evidence, err := json.Marshal(tdx.TdxEvidence{Quote: base64.StdEncoding.EncodeToString(quote)})
	if err != nil {
		return err
	}
	envelope := teetypes.AttestationEvidence{
		Platform: teetypes.PlatformTDX,
		Evidence: evidence,
	}
	policy := Params{
		TDXTCBStatuses: []teetypes.TdxTcbStatus{teetypes.TdxUpToDate},
	}
	_, _, err = verifyTDXStatus(ctx, envelope, policy, getter, at)
	return err
}
