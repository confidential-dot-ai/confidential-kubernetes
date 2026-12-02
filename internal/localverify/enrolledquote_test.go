package localverify

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
)

func TestVerifyEnrolledTDXQuoteRequiresUpToDate(t *testing.T) {
	_, evidence := envelopeFixture(t, "tdx-evidence.json")
	var outOfDate tdx.TdxEvidence
	if err := json.Unmarshal(evidence, &outOfDate); err != nil {
		t.Fatal(err)
	}
	quote, err := base64.StdEncoding.DecodeString(outOfDate.Quote)
	if err != nil {
		t.Fatal(err)
	}
	err = VerifyEnrolledTDXQuote(t.Context(), quote, loadRecordedPCS(t, recordedPCSPath), recordedPCSTime)
	if err == nil || !strings.Contains(err.Error(), "OutOfDate is not accepted") {
		t.Fatalf("an OutOfDate platform's quote = %v, want a refusal", err)
	}
}
