package steps

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/cucumber/godog"
	"github.com/google/go-tdx-guest/testing/testdata"

	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

func envelopeOf(t *testing.T, platform teetypes.PlatformType, evidence any) []byte {
	t.Helper()
	ev, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	env, err := json.Marshal(teetypes.AttestationEvidence{Platform: platform, Evidence: ev})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// The edit changes the launch measurement and nothing else: the rest of the
// report or quote survives the round trip through its ABI byte for byte.
func TestWithMeasurementEditsOnlyTheMeasurement(t *testing.T) {
	mock := make([]byte, snp.ReportSize) // as the kind mock issues it
	mock[0], mock[0x0A] = 0x02, 0x03
	for _, tc := range []struct {
		name     string
		platform teetypes.PlatformType
		raw      []byte
		offset   int
		evidence func(b64 string) any
		read     func(t *testing.T, ev json.RawMessage) string
	}{
		{"snp", teetypes.PlatformSNP, mock, 0x90,
			func(b string) any { return snp.SnpEvidence{AttestationReport: b} },
			func(t *testing.T, ev json.RawMessage) string {
				var e snp.SnpEvidence
				if err := json.Unmarshal(ev, &e); err != nil {
					t.Fatal(err)
				}
				return e.AttestationReport
			}},
		{"tdx v4", teetypes.PlatformTDX, testdata.RawQuote, 48 + 136, tdxEvidence, tdxQuote},
		{"tdx v5", teetypes.PlatformTDX, testdata.RawQuoteV5, 48 + 6 + 136, tdxEvidence, tdxQuote},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := envelopeOf(t, tc.platform, tc.evidence(base64.StdEncoding.EncodeToString(tc.raw)))
			out, err := withMeasurement(env, func(m []byte) { m[0] ^= 0xFF })
			if err != nil {
				t.Fatal(err)
			}
			var got teetypes.AttestationEvidence
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatal(err)
			}
			edited, _ := base64.StdEncoding.DecodeString(tc.read(t, got.Evidence))
			want := bytes.Clone(tc.raw)
			want[tc.offset] ^= 0xFF
			if got.Platform != tc.platform || !bytes.Equal(edited, want) {
				t.Errorf("the edit changed other than byte %d of the %s evidence", tc.offset, tc.name)
			}
		})
	}
}

func tdxEvidence(b string) any { return tdx.TdxEvidence{Quote: b} }

func tdxQuote(t *testing.T, ev json.RawMessage) string {
	var e tdx.TdxEvidence
	if err := json.Unmarshal(ev, &e); err != nil {
		t.Fatal(err)
	}
	return e.Quote
}

// An /attest answer sends only the envelope on: the collateral an attestation
// service attaches is a field the Trust Authority's attest request refuses.
func TestEvidenceEnvelopeKeepsPlatformAndEvidence(t *testing.T) {
	answer := []byte(`{"platform":"snp","evidence":{"attestation_report":"AA=="},"collateral":[{"url":"u","body":"b"}]}`)
	out, err := evidenceEnvelope(answer)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(out, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 2 || string(fields["platform"]) != `"snp"` || string(fields["evidence"]) != `{"attestation_report":"AA=="}` {
		t.Errorf("got %s, want only the platform and the evidence", out)
	}
	for _, bad := range []string{`not json`, `{"evidence":{}}`, `{"platform":"snp"}`} {
		if _, err := evidenceEnvelope([]byte(bad)); err == nil {
			t.Errorf("%s: got an envelope, want an error", bad)
		}
	}
}

// TDX evidence comes with the journal's digests in extend order; an empty
// journal lists none, evidence of another platform needs none, and TDX
// evidence without the journal is the backend's error.
func TestRuntimeExtensions(t *testing.T) {
	a, b := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	answer := func(platform teetypes.PlatformType, journal *string) []byte {
		m := map[string]any{"platform": platform, "evidence": map[string]string{}}
		if journal != nil {
			m["measured_policies"] = *journal
		}
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	text, empty := a+"\n"+b+"\n", ""
	got, err := runtimeExtensions(answer(teetypes.PlatformTDX, &text))
	if err != nil || len(got) != 2 || got[0] != a || got[1] != b {
		t.Errorf("got %v, %v; want [%s %s]", got, err, a, b)
	}
	if got, err := runtimeExtensions(answer(teetypes.PlatformTDX, &empty)); err != nil || got != nil {
		t.Errorf("an empty journal: got %v, %v; want nil", got, err)
	}
	if got, err := runtimeExtensions(answer(teetypes.PlatformSNP, nil)); err != nil || got != nil {
		t.Errorf("SEV-SNP: got %v, %v; want nil", got, err)
	}
	if _, err := runtimeExtensions(answer(teetypes.PlatformTDX, nil)); err == nil {
		t.Error("TDX without measured_policies: got no error")
	}
}

func TestWithMeasurementSkipsOtherPlatforms(t *testing.T) {
	env := envelopeOf(t, teetypes.PlatformType("azure-snp"), map[string]string{"hcl_report": "AA=="})
	if _, err := withMeasurement(env, func([]byte) {}); !errors.Is(err, godog.ErrSkip) {
		t.Errorf("got %v, want a skip", err)
	}
}
