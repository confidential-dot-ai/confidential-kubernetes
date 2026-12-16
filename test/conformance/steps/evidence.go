package steps

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	sevabi "github.com/google/go-sev-guest/abi"
	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"

	"github.com/confidential-dot-ai/attestation-go/armtls"
	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
)

// evidenceEnvelope keeps the {platform, evidence} envelope a requester sends,
// as pkg/attestclient does: an attestation service's /attest answer may carry
// more, such as the collateral it attached, which the Trust Authority's
// attest request refuses.
func evidenceEnvelope(answer []byte) ([]byte, error) {
	var env teetypes.AttestationEvidence
	if err := json.Unmarshal(answer, &env); err != nil {
		return nil, err
	}
	if env.Platform == "" || len(env.Evidence) == 0 {
		return nil, fmt.Errorf("no platform or no evidence")
	}
	return json.Marshal(env)
}

// runtimeExtensions is the TDX RTMR[3] runtime extension list a requester
// sends beside TDX evidence: the node's measured-policy journal the backend
// read right after the quote (its answer's measured_policies). The Trust
// Authority replays it before it admits the node. It is nil off TDX, which
// has no such register.
func runtimeExtensions(answer []byte) ([]string, error) {
	var a struct {
		Platform         teetypes.PlatformType `json:"platform"`
		MeasuredPolicies *string               `json:"measured_policies"`
	}
	if err := json.Unmarshal(answer, &a); err != nil {
		return nil, err
	}
	if !a.Platform.IsTDX() {
		return nil, nil
	}
	if a.MeasuredPolicies == nil {
		return nil, fmt.Errorf("the backend's TDX evidence carries no measured_policies")
	}
	return parseJournal(*a.MeasuredPolicies)
}

// parseJournal reads a measured-policy journal's text with attestation-go's
// reader, which takes a path, and its cap on the list: nil when it lists
// nothing.
func parseJournal(text string) ([]string, error) {
	f, err := os.CreateTemp("", "measured-policies")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	list, err := runtimemeasure.ReadJournal(f.Name())
	if err != nil {
		return nil, fmt.Errorf("the node's measured-policy journal: %w", err)
	}
	if len(list) > armtls.MaxRuntimeExtensions {
		return nil, fmt.Errorf("the node's measured-policy journal lists %d policies, over the cap of %d", len(list), armtls.MaxRuntimeExtensions)
	}
	return list, nil
}

// withMeasurement is the {platform, evidence} envelope with edit applied to
// its launch measurement: an SEV-SNP report's MEASUREMENT or a TDX quote's
// MRTD, the rest of the report or quote as it was.
func withMeasurement(envelope []byte, edit func(measurement []byte)) ([]byte, error) {
	var env teetypes.AttestationEvidence
	if err := json.Unmarshal(envelope, &env); err != nil {
		return nil, err
	}
	var err error
	switch env.Platform.Family() {
	case teetypes.FamilySNP:
		var ev snp.SnpEvidence
		if err := json.Unmarshal(env.Evidence, &ev); err != nil {
			return nil, fmt.Errorf("the SEV-SNP evidence: %w", err)
		}
		if ev.AttestationReport, err = editBase64(ev.AttestationReport, func(raw []byte) ([]byte, error) {
			report, err := sevabi.ReportToProto(raw)
			if err != nil {
				return nil, err
			}
			edit(report.Measurement)
			out, err := sevabi.ReportToAbiBytes(report)
			return append(out, raw[len(out):]...), err
		}); err != nil {
			return nil, fmt.Errorf("the SEV-SNP report: %w", err)
		}
		env.Evidence, err = json.Marshal(ev)
	case teetypes.FamilyTDX:
		var ev tdx.TdxEvidence
		if err := json.Unmarshal(env.Evidence, &ev); err != nil {
			return nil, fmt.Errorf("the TDX evidence: %w", err)
		}
		if ev.Quote, err = editBase64(ev.Quote, func(raw []byte) ([]byte, error) {
			quote, err := tdxabi.QuoteToProto(raw)
			if err != nil {
				return nil, err
			}
			switch q := quote.(type) {
			case *tdxpb.QuoteV4:
				edit(q.GetTdQuoteBody().GetMrTd())
			case *tdxpb.QuoteV5:
				edit(q.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5().GetMrTd())
			default:
				return nil, fmt.Errorf("a %T, whose MRTD this suite does not edit", quote)
			}
			return tdxabi.QuoteToAbiBytes(quote)
		}); err != nil {
			return nil, fmt.Errorf("the TDX quote: %w", err)
		}
		env.Evidence, err = json.Marshal(ev)
	default:
		return nil, skipf("the %s evidence carries a launch measurement this suite does not edit", env.Platform)
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

func editBase64(s string, edit func([]byte) ([]byte, error)) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	out, err := edit(raw)
	return base64.StdEncoding.EncodeToString(out), err
}
