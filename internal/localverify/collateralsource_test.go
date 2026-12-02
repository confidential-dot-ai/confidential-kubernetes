package localverify

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"
	tdxtrust "github.com/google/go-tdx-guest/verify/trust"

	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
)

// Intel's answers recorded for testdata/uptodate/quote.bin judged it UpToDate on this day.
var upToDateDay = time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC)

// generationOf is a generation file holding Intel's recorded answers, prepared at preparedAt.
func generationOf(t *testing.T, recorded *recordedPCS, preparedAt time.Time) []byte {
	t.Helper()
	prepared := generation.Generation{PreparedAt: preparedAt}
	for address, answer := range recorded.responses {
		object, err := generation.NewIntelObject(address, http.Header(answer.Header), answer.Body)
		if err != nil {
			t.Fatal(err)
		}
		prepared.Objects = append(prepared.Objects, object)
	}
	file, err := prepared.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func offlineSourceOf(t *testing.T, recorded *recordedPCS, preparedAt time.Time) CollateralSource {
	t.Helper()
	source, err := SourceOf(generationOf(t, recorded, preparedAt))
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func refuseTheNetwork(t *testing.T) {
	t.Helper()
	online := pcsGetter
	pcsGetter = func() tdxtrust.HTTPSGetter {
		t.Fatal("an offline verification asked Intel's services")
		return nil
	}
	t.Cleanup(func() { pcsGetter = online })
}

func upToDateQuote(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile("testdata/uptodate/quote.bin")
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := json.Marshal(tdx.TdxEvidence{Quote: base64.StdEncoding.EncodeToString(raw)})
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}

func TestSourceOfNoGenerationIsTheVendors(t *testing.T) {
	source, err := SourceOf(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, connected := source.(Vendors); !connected {
		t.Fatalf("SourceOf(nil) = %T, want the vendors' services", source)
	}
}

func TestSourceOfRefusesAFileThatIsNotAGeneration(t *testing.T) {
	for name, file := range map[string][]byte{
		"an empty file":   {},
		"an empty object": []byte("{}"),
	} {
		if source, err := SourceOf(file); err == nil {
			t.Errorf("%s: SourceOf = %T, want a refusal", name, source)
		}
	}
}

func TestOfflineSourceJudgesAtThePreparationTime(t *testing.T) {
	refuseTheNetwork(t)
	offline := offlineSourceOf(t, loadRecordedPCS(t, "testdata/uptodate/pcs.json"), upToDateDay)
	result, _, err := offline.Verify(t.Context(), "tdx", upToDateQuote(t), Params{})
	if err != nil {
		t.Fatalf("the generation's own day has passed, and its verdict must not: %v", err)
	}
	if result.TCBStatus == nil || result.TCBStatus.TCBStatus != teetypes.TdxUpToDate {
		t.Fatalf("verified TCB %v, want UpToDate", result.TCBStatus)
	}
}

func TestOfflineSourceRefuses(t *testing.T) {
	refuseTheNetwork(t)
	upToDate := loadRecordedPCS(t, "testdata/uptodate/pcs.json")
	_, outOfDateEvidence := envelopeFixture(t, "tdx-evidence.json")
	recordedTCBInfo := pcs.TcbInfoURL("00a06d080000")
	otherPlatform := loadRecordedPCS(t, "testdata/uptodate/pcs.json")
	otherPlatform.responses[pcs.TcbInfoURL("00906ed50000")] = otherPlatform.responses[recordedTCBInfo]
	delete(otherPlatform.responses, recordedTCBInfo)
	for name, tc := range map[string]struct {
		source   CollateralSource
		platform string
		evidence json.RawMessage
		policy   Params
		refusal  string
	}{
		"evidence that is not TDX": {
			source:   offlineSourceOf(t, upToDate, upToDateDay),
			platform: "snp",
			evidence: upToDateQuote(t),
			refusal:  "TDX evidence only",
		},
		"Azure TDX evidence": {
			source:   offlineSourceOf(t, upToDate, upToDateDay),
			platform: "az-tdx",
			evidence: upToDateQuote(t),
			refusal:  "TDX evidence only",
		},
		"a caller that accepts a weaker status": {
			source:   offlineSourceOf(t, upToDate, upToDateDay),
			platform: "tdx",
			evidence: upToDateQuote(t),
			policy:   Params{TDXTCBStatuses: []teetypes.TdxTcbStatus{teetypes.TdxUpToDate, teetypes.TdxOutOfDate}},
			refusal:  "cannot accept OutOfDate",
		},
		"a platform the generation judges OutOfDate": {
			source:   offlineSourceOf(t, loadRecordedPCS(t, recordedPCSPath), recordedPCSTime),
			platform: "tdx",
			evidence: outOfDateEvidence,
			refusal:  "OutOfDate is not accepted",
		},
		"a preparation time past the objects' validity": {
			source:   offlineSourceOf(t, upToDate, upToDateDay.AddDate(1, 0, 0)),
			platform: "tdx",
			evidence: upToDateQuote(t),
			refusal:  "tcbInfo has expired",
		},
		"a generation without the platform's TCB Info": {
			source:   offlineSourceOf(t, otherPlatform, upToDateDay),
			platform: "tdx",
			evidence: upToDateQuote(t),
			refusal:  "the generation holds no answer",
		},
	} {
		_, _, err := tc.source.Verify(t.Context(), tc.platform, tc.evidence, tc.policy)
		if err == nil || !strings.Contains(err.Error(), tc.refusal) {
			t.Errorf("%s: Verify = %v, want a refusal naming %q", name, err, tc.refusal)
		}
		if _, unavailable := errors.AsType[*CollateralError](err); unavailable {
			t.Errorf("%s: refused as unavailable collateral, and a generation's refusal is a verdict: %v", name, err)
		}
	}
}
