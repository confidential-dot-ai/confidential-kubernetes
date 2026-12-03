package localverify

import (
	"context"
	"errors"
	"fmt"

	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
)

// VerifySiteSNPReport verifies a raw SNP report with the VCEK the generation
// enrolls for the chip and reported TCB the report names, judged at the
// generation's preparation time. A VCEK sent beside the report is never used.
//
// INVARIANT: every error is a verdict; none means the verdict was unavailable.
func VerifySiteSNPReport(ctx context.Context, report []byte, checked CheckedAMDGeneration, p Params) (*teetypes.VerificationResult, error) {
	if p.AllowDebug {
		return nil, errors.New("an offline cluster does not accept a debug guest")
	}
	vcek, err := EnrolledVCEKNamedBy(ctx, report, checked)
	if err != nil {
		return nil, err
	}
	g := checked.generation
	minimum := stricterTCB(vcek.MinTCB, p.MinTCB)
	params := p.VerifyParams
	params.MinTCB = &minimum
	result, err := snp.VerifyReportContext(ctx, report, vcek.DER, params, teetypes.PlatformSNP, snp.MinReportVersion, snp.Options{Now: g.PreparedAt})
	if err != nil {
		return nil, verdict(err)
	}
	if err := refuseMigrationAgent(result); err != nil {
		return nil, err
	}
	if err := requireTCBsAtLeast(result, minimum); err != nil {
		return nil, err
	}
	if err := enforceResult(result, p); err != nil {
		return nil, err
	}
	return result, nil
}

// EnrolledVCEKNamedBy returns the enrolled VCEK for the chip and reported
// TCB the report names. The report is not authenticated here: the VCEK
// identifies the report only once VerifySiteSNPReport passes.
func EnrolledVCEKNamedBy(ctx context.Context, report []byte, checked CheckedAMDGeneration) (generation.EnrolledVCEK, error) {
	named := &vcekURLRecorder{}
	_, err := snp.VerifyReportContext(ctx, report, nil, teetypes.VerifyParams{}, teetypes.PlatformSNP, snp.MinReportVersion, snp.Options{Getter: named})
	if named.url == "" {
		return generation.EnrolledVCEK{}, fmt.Errorf("the report names no VCEK: %v", err)
	}
	return checked.generation.EnrolledVCEKAt(named.url)
}

// vcekURLRecorder records the KDS URL attestation-go asks for a report's
// VCEK at, and answers nothing.
type vcekURLRecorder struct {
	url string
}

var errRecordedOnly = errors.New("the VCEK URL is recorded, not fetched")

func (r *vcekURLRecorder) Get(url string) ([]byte, error) {
	r.url = url
	return nil, errRecordedOnly
}

// verdict drops the error chain, so no caller reads an offline verdict as
// collateral that was unavailable.
func verdict(err error) error {
	return errors.New(err.Error())
}

// stricterTCB is site's minimum raised, component by component, to any
// higher component of requested.
func stricterTCB(site teetypes.SnpTcb, requested *teetypes.SnpTcb) teetypes.SnpTcb {
	if requested == nil {
		return site
	}
	stricter := teetypes.SnpTcb{
		Bootloader: max(site.Bootloader, requested.Bootloader),
		Tee:        max(site.Tee, requested.Tee),
		Snp:        max(site.Snp, requested.Snp),
		Microcode:  max(site.Microcode, requested.Microcode),
		FMC:        requested.FMC,
	}
	return stricter
}

// refuseMigrationAgent refuses a guest whose policy lets a migration agent
// read its memory.
func refuseMigrationAgent(result *teetypes.VerificationResult) error {
	policy, _ := result.Claims.PlatformData["policy"].(map[string]any)
	if allowed, known := policy["migrate_ma"].(bool); !known || allowed {
		return errors.New("an offline cluster does not accept a guest that allows a migration agent")
	}
	return nil
}

// requireTCBsAtLeast requires the authenticated reported, committed and
// launch TCB each to meet minimum in every component.
func requireTCBsAtLeast(result *teetypes.VerificationResult, minimum teetypes.SnpTcb) error {
	tcbs, err := snpTCBsOf(result.Claims)
	if err != nil {
		return err
	}
	for name, tcb := range map[string]teetypes.SnpTcb{
		"reported":  tcbs.reported,
		"committed": tcbs.committed,
		"launch":    tcbs.launch,
	} {
		if !meetsMinTCB(tcb, minimum) {
			return fmt.Errorf("the %s TCB %s is below the minimum TCB %s", name, tcbString(tcb), tcbString(minimum))
		}
	}
	return nil
}

type snpTCBs struct {
	reported, committed, launch teetypes.SnpTcb
}

// snpTCBsOf reads the three TCBs of an SNP verifier's claims.
func snpTCBsOf(claims teetypes.Claims) (snpTCBs, error) {
	reported := claims.TCB
	if reported.Bootloader == nil || reported.Tee == nil || reported.Snp == nil || reported.Microcode == nil {
		return snpTCBs{}, errors.New("the verifier's claims carry no reported TCB")
	}
	committed, err := platformTCB(claims, "committed_tcb")
	if err != nil {
		return snpTCBs{}, err
	}
	launch, err := platformTCB(claims, "launch_tcb")
	if err != nil {
		return snpTCBs{}, err
	}
	return snpTCBs{
		reported: teetypes.SnpTcb{
			Bootloader: *reported.Bootloader,
			Tee:        *reported.Tee,
			Snp:        *reported.Snp,
			Microcode:  *reported.Microcode,
		},
		committed: committed,
		launch:    launch,
	}, nil
}

// platformTCB reads a TCB the verifier's platform data names key.
func platformTCB(claims teetypes.Claims, key string) (teetypes.SnpTcb, error) {
	tcb, isTCB := claims.PlatformData[key].(teetypes.SnpTcb)
	if !isTCB {
		return teetypes.SnpTcb{}, fmt.Errorf("the verifier's claims carry no %s", key)
	}
	return tcb, nil
}
