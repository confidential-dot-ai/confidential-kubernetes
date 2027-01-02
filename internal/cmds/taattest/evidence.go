package taattest

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nodeservices"
)

// EvidenceProvider yields TEE attestation evidence whose report_data equals
// the endpoint's transcript hash (overenc.IdentityTranscriptHash for
// attest-pq, overenc.LBTranscriptHash for attest-lb). The returned evidence is
// the platform's attestation-rs evidence JSON (SnpEvidence, AzSnpEvidence,
// TdxEvidence, …) the client verifier consumes verbatim.
type EvidenceProvider interface {
	Evidence(ctx context.Context, reportData []byte) (evidence json.RawMessage, platform, generation string, err error)
}

var _ EvidenceProvider = LiveEvidenceProvider{}

// LiveEvidenceProvider asks the local attestation-api for a fresh report
// bound to reportData. This is the production path; it requires a reachable
// attestation-api and runs inside the LB's CVM.
type LiveEvidenceProvider struct {
	Client remote.Client
	// Platform is the one the attestation-api attests as; empty takes the one
	// it detects, which must be exactly tdx or snp.
	Platform teetypes.PlatformType
	// Generation is the AMD processor generation the browser's bare-SNP
	// verifier needs. It is meaningful only for PlatformSnp; the other
	// platforms auto-detect (az-snp) or have no generation concept (TDX),
	// and the bundle field is left empty for them.
	Generation string
}

// Evidence implements EvidenceProvider against the attestation-api.
func (p LiveEvidenceProvider) Evidence(ctx context.Context, reportData []byte) (json.RawMessage, string, string, error) {
	resp, err := p.Client.Attest(ctx, remote.AttestRequest{
		ReportData: reportData,
		Platform:   p.Platform,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("attestation-api: %w", err)
	}
	platform, err := p.evidencePlatform(resp.Platform)
	if err != nil {
		return nil, "", "", err
	}
	generation := p.Generation
	if platform != string(teetypes.PlatformSNP) {
		generation = ""
	}
	return resp.Evidence, platform, generation, nil
}

// evidencePlatform is the platform of the evidence. With none configured, it
// is the detected one, exactly tdx or snp; else the reported one, or the
// configured one when none is reported.
func (p LiveEvidenceProvider) evidencePlatform(reported teetypes.PlatformType) (string, error) {
	if p.Platform == "" {
		return nodeservices.NodePlatform(reported)
	}
	if reported == "" {
		return string(p.Platform), nil
	}
	return string(reported), nil
}
