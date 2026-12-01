package localverify

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"
	tdxtrust "github.com/google/go-tdx-guest/verify/trust"

	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sitecollateral"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/sitetest"
)

func TestSelectedSiteChecksIntelSignaturesAndStatus(t *testing.T) {
	online := pcsGetter
	pcsGetter = func() tdxtrust.HTTPSGetter {
		t.Fatal("site verification consulted public Intel PCS")
		return nil
	}
	t.Cleanup(func() { pcsGetter = online })
	platform, evidence := envelopeFixture(t, "tdx-evidence.json")
	policy := Params{TDXCollateralProfile: serveIntelSnapshot(t, loadRecordedPCS(t, recordedPCSPath), recordedPCSTime).Profile}
	_, _, err := VerifyWithCollateralExpiry(t.Context(), platform, evidence, policy)
	if err == nil || !strings.Contains(err.Error(), "OutOfDate is not accepted") {
		t.Fatalf("want the recorded platform rejected under the default site policy, got %v", err)
	}
	corrupted := serveIntelSnapshot(t, loadRecordedPCS(t, recordedPCSPath), recordedPCSTime)
	corrupted.ServeBody(t, pcs.TcbInfoURL("b0c06f000000"), []byte("corrupt"))
	policy.TDXCollateralProfile = corrupted.Profile
	_, _, err = VerifyWithCollateralExpiry(t.Context(), platform, evidence, policy)
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("corrupted snapshot object must fail its digest check, got %v", err)
	}
	var unavailable *CollateralError
	if errors.As(err, &unavailable) {
		t.Fatalf("a corrupted snapshot object is a verdict, not unavailable collateral: %v", err)
	}
	policy.TDXTCBStatuses = []teetypes.TdxTcbStatus{teetypes.TdxOutOfDate}
	if _, _, err := VerifyWithCollateralExpiry(t.Context(), platform, evidence, policy); err == nil || !strings.Contains(err.Error(), "cannot accept OutOfDate") {
		t.Fatalf("site policy accepted relaxed Intel status: %v", err)
	}
}

// serveIntelSnapshot serves the recorded Intel responses as the site selection at at.
func serveIntelSnapshot(t *testing.T, recorded *recordedPCS, at time.Time) *sitetest.Served {
	t.Helper()
	var responses []sitecollateral.Response
	for name, response := range recorded.responses {
		responses = append(responses, sitecollateral.Response{
			Name:   name,
			Header: response.Header,
			Body:   response.Body,
		})
	}
	return sitetest.Serve(t, sitetest.Site{
		Target:    "tdx-worker",
		Time:      at,
		Responses: responses,
	})
}

func TestSelectedSiteAcceptsCurrentIntelStatus(t *testing.T) {
	raw, err := os.ReadFile("testdata/uptodate/quote.bin")
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := json.Marshal(tdx.TdxEvidence{Quote: base64.StdEncoding.EncodeToString(raw)})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC)
	policy := Params{TDXCollateralProfile: serveIntelSnapshot(t, loadRecordedPCS(t, "testdata/uptodate/pcs.json"), at).Profile}
	res, expires, err := VerifyWithCollateralExpiry(t.Context(), "tdx", evidence, policy)
	if err != nil {
		t.Fatal(err)
	}
	if res.TCBStatus == nil || res.TCBStatus.TCBStatus != teetypes.TdxUpToDate {
		t.Fatalf("verified TCB %v, want UpToDate", res.TCBStatus)
	}
	if expires == nil || !expires.Equal(at.Add(time.Hour)) {
		t.Fatalf("verdict expiry %v, want the selection expiry %s", expires, at.Add(time.Hour))
	}
}
