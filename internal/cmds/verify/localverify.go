package verify

import (
	"context"
	"errors"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
)

// collateralSourceOf is localverify.SourceOf in production, a stub in tests.
var collateralSourceOf = localverify.SourceOf

// plannedCollateral is the collateral source of one run and how its verdict names it.
type plannedCollateral struct {
	localverify.CollateralSource
	offline bool
}

// plannedCollateral selects the source once, from the pins and --collateral.
func (cfg config) plannedCollateral(pins refvalues.ReferenceValues) (plannedCollateral, error) {
	generationFile, err := cmdsutil.ClusterGeneration(pins, cfg.collateral)
	if err != nil {
		return plannedCollateral{}, err
	}
	offline := generationFile != nil
	if offline && cfg.tdxOffline {
		return plannedCollateral{}, errors.New("--tdx-offline skips the Intel TCB status check, which an offline cluster's generation requires")
	}
	source, err := collateralSourceOf(generationFile)
	if err != nil {
		return plannedCollateral{}, err
	}
	return plannedCollateral{CollateralSource: source, offline: offline}, nil
}

func (c plannedCollateral) tdxVerificationMode() string {
	if c.offline {
		return "offline TDX verification"
	}
	return "online TDX verification"
}

// describe names the Intel objects behind a status and when they stop being current.
func (c plannedCollateral) describe(currentUntil time.Time) string {
	if c.offline {
		return "offline generation, Intel objects current until " + currentUntil.Format(time.RFC3339)
	}
	return "Intel PCS collateral, expires " + currentUntil.Format(time.RFC3339)
}

// The CLI enforces launch pins after verification so it can report a rejected measurement.
func verifyInProcess(ctx context.Context, ev *evidence, plan *verifyPlan, minTCB *teetypes.SnpTcb) (*teetypes.VerificationResult, *time.Time, error) {
	res, expiresAt, err := plan.collateral.Verify(ctx, ev.platform, ev.rawEvidence, localverify.Params{
		ExpectedReportData:    ev.erd,
		ExpectedInitDataHash:  plan.initDataHash,
		AllowDebug:            plan.policy.Policy.AllowDebug,
		MinTCB:                minTCB,
		TDXTCBStatuses:        plan.tdxTCBStatuses,
		IntelCollateralMirror: plan.intelCollateralMirror,
	})
	if err != nil {
		if _, ok := errors.AsType[*localverify.CollateralError](err); ok {
			return nil, nil, &connectError{err: err}
		}
		return nil, nil, &securityError{err: err}
	}
	return res, expiresAt, nil
}
