package verify

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taconn"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
)

// checkTAEvidence holds the Trust Authority's mesh CA evidence, which the
// router publishes, to the verified log l and to images, the Trust Authority
// images the client accepts (--ta-images). It returns the log it checked
// against: l, or l read on to a newer head the evidence names.
func checkTAEvidence(ctx context.Context, cfg config, logs *logReader, l *cdschain.Log, images refvalues.ReferenceValues) (*cdschain.Log, error) {
	e, err := published.ReadCAEvidence(ctx, logs.get, logs.base)
	if err != nil {
		return l, &connectError{err: fmt.Errorf("the Trust Authority's mesh CA evidence: %w", err)}
	}
	if e.Head.Seq > l.Head.Seq {
		// The Trust Authority attested a head written after the log was read.
		if err := logs.read(ctx); err != nil {
			return l, err
		}
		if l, err = logs.verifier.Log(); err != nil {
			return l, err
		}
	}
	if _, err := verifyTAEvidence(ctx, cfg, l, e, images); err != nil {
		if isConnectError(err) {
			return l, err
		}
		return l, &cdschain.Error{Code: cdschain.CodeEvidenceInvalid, Err: err}
	}
	return l, nil
}

// publishedGetter reads what the router publishes from any peer: a client
// verifies what it returns. A 404 is errNotFound.
func publishedGetter(cfg config) published.Getter {
	client := policyClient(cfg.server, cfg.timeout)
	return func(ctx context.Context, url string) ([]byte, error) { return fetchPolicy(ctx, client, url) }
}

// verifyTAEvidence requires e to hold to the log and to be evidence of a
// Trust Authority running a build the log accepts at its head whose image is
// one of images, and returns the mesh CA certificate it vouches for.
func verifyTAEvidence(ctx context.Context, cfg config, l *cdschain.Log, e published.CAEvidence, images refvalues.ReferenceValues) (*x509.Certificate, error) {
	caCert, reportData, err := e.Check(l, time.Now())
	if err != nil {
		return nil, err
	}
	documents, _ := l.Documents(l.Head.Seq)
	accepted := published.AcceptedImages(documents.AcceptedBuilds, images)
	if len(accepted) == 0 {
		return nil, errors.New("no Trust Authority build the log accepts runs an image --ta-images names")
	}
	var envelope teetypes.AttestationEvidence
	if err := json.Unmarshal(e.Evidence, &envelope); err != nil {
		return nil, fmt.Errorf("the Trust Authority's evidence envelope: %w", err)
	}
	statuses, err := cfg.acceptedTDXStatuses()
	if err != nil {
		return nil, err
	}
	digests := make([][]byte, len(accepted))
	for i, image := range accepted {
		digests[i] = image.Digest
	}
	params := localverify.Params{Measurements: digests, TDXTCBStatuses: statuses, TDXCollateralProfile: cfg.tdxCollateralProfile}
	params.ExpectedReportData = reportData
	check := taconn.ImagePinVerifier{Verifier: localPinVerifier{}, Images: accepted}
	result, err := check.Verify(ctx, string(envelope.Platform), envelope.Evidence, params)
	if err != nil {
		if _, ok := errors.AsType[*localverify.CollateralError](err); ok {
			return nil, &connectError{err: err}
		}
		return nil, fmt.Errorf("the Trust Authority's evidence: %w", err)
	}
	if err := enforceMinTCB(string(envelope.Platform), cfg, result); err != nil {
		return nil, fmt.Errorf("the Trust Authority's evidence: %w", err)
	}
	return caCert, nil
}

// loadTAImages reads --ta-images.
func loadTAImages(path string) (refvalues.ReferenceValues, error) {
	images, err := cmdsutil.ImagePolicySource{File: path}.Values()
	if err == nil && images.Empty() {
		err = errors.New("it names no image")
	}
	if err != nil {
		return refvalues.ReferenceValues{}, fmt.Errorf("--ta-images: %w", err)
	}
	return images, nil
}

// localPinVerifier verifies evidence in process, as the router's is.
type localPinVerifier struct{}

func (localPinVerifier) Verify(ctx context.Context, platform string, evidence json.RawMessage, params localverify.Params) (*teetypes.VerificationResult, error) {
	result, _, err := verifyLocally(ctx, platform, evidence, params)
	return result, err
}
