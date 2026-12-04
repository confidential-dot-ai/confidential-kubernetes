package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taconn"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// caEvidencePath is the router's relay of its Trust Authority's mesh CA
// evidence.
const caEvidencePath = "/.well-known/c8s/ca-evidence"

// maxCAEvidenceBytes bounds the evidence answer read.
const maxCAEvidenceBytes = 256 << 10

// taEvidenceClockAllowance is how far ahead of this client's clock the
// evidence may be dated.
const taEvidenceClockAllowance = 5 * time.Minute

// checkTAEvidence proves that the log's genesis CA key, the key every leaf
// the client accepts chains to, is held by a Trust Authority running an image
// in --ta-images: the router relays that Trust Authority's evidence over the
// key, which must verify against a build the log accepts whose image is one
// of them. The launch file of that build, which names the cluster's operator
// keys, comes from the log; the code that enforces it comes from the image
// the client chose.
func checkTAEvidence(ctx context.Context, cfg config, logs *logReader, l *cdschain.Log, report *PolicyLogReport, now time.Time) error {
	images, err := loadTAImages(cfg.taImages)
	if err != nil {
		return err
	}
	e, err := logs.caEvidence(ctx)
	if err != nil {
		return err
	}
	invalid := func(format string, args ...any) error {
		return &cdschain.Error{Code: cdschain.CodeEvidenceInvalid, Err: fmt.Errorf("Trust Authority evidence: "+format, args...)}
	}
	if e.Cluster != l.Cluster {
		return invalid("of cluster %q, the log is of %q", e.Cluster, l.Cluster)
	}
	key, err := cdschain.ParseCAKey([]byte(e.CAKey))
	if err != nil {
		return invalid("%v", err)
	}
	if err := l.CheckCA(key); err != nil {
		return err
	}
	issued := time.Unix(e.IssuedAt, 0)
	switch age := now.Sub(issued); {
	case age > cfg.taEvidenceMaxAge:
		return invalid("taken %s ago, more than --ta-evidence-max-age %s", age.Round(time.Second), cfg.taEvidenceMaxAge)
	case age < -taEvidenceClockAllowance:
		return invalid("dated %s ahead of this client's clock", (-age).Round(time.Second))
	}
	builds := l.State().Pins()
	released := releasedBuilds(builds, images)
	if len(released) == 0 {
		return invalid("no build the log accepts runs an image --ta-images names")
	}
	reportData, err := taha.MeshCAReportData(e.Cluster, key, e.IssuedAt)
	if err != nil {
		return invalid("%v", err)
	}
	var envelope teetypes.AttestationEvidence
	if err := json.Unmarshal(e.Evidence, &envelope); err != nil {
		return invalid("evidence envelope: %v", err)
	}
	statuses, _ := cfg.acceptedTDXStatuses()
	params := localverify.Params{Measurements: digestsOf(released), TDXTCBStatuses: statuses, TDXCollateralProfile: cfg.tdxCollateralProfile}
	params.ExpectedReportData = reportData
	check := taconn.ImagePinVerifier{Verifier: localPinVerifier{}, Images: released}
	if _, err := check.Verify(ctx, string(envelope.Platform), envelope.Evidence, params); err != nil {
		if _, ok := errors.AsType[*localverify.CollateralError](err); ok {
			return &connectError{err: err}
		}
		return invalid("%v", err)
	}
	report.TAEvidence = fmt.Sprintf("mesh CA key held by a Trust Authority of an accepted image, evidence taken %s", issued.UTC().Format(time.RFC3339))
	return nil
}

// loadTAImages reads --ta-images.
func loadTAImages(path string) (refvalues.ReferenceValues, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return refvalues.ReferenceValues{}, fmt.Errorf("--ta-images: %w", err)
	}
	images, err := refvalues.Parse(data)
	if err == nil && images.Empty() {
		err = errors.New("it names no image")
	}
	if err != nil {
		return refvalues.ReferenceValues{}, fmt.Errorf("--ta-images: %w", err)
	}
	return images, nil
}

// releasedBuilds returns the images of the log's accepted builds that run an
// image of images, whatever launch file they bind: the launch digest, and on
// TDX RTMR[1] and RTMR[2], are equal.
func releasedBuilds(builds, images refvalues.ReferenceValues) []remote.ImagePin {
	if builds.Family != images.Family {
		return nil
	}
	var released []remote.ImagePin
	for _, b := range builds.Images {
		for _, image := range images.Images {
			if sameImage(b, image) {
				released = append(released, b)
				break
			}
		}
	}
	return released
}

func sameImage(a, b remote.ImagePin) bool {
	if !bytes.Equal(a.Digest, b.Digest) {
		return false
	}
	for _, i := range []int{1, 2} {
		if !bytes.Equal(a.Registers[i], b.Registers[i]) {
			return false
		}
	}
	return true
}

func digestsOf(images []remote.ImagePin) [][]byte {
	digests := make([][]byte, len(images))
	for i, image := range images {
		digests[i] = image.Digest
	}
	return digests
}

// localPinVerifier verifies evidence in process, as the router's is.
type localPinVerifier struct{}

func (localPinVerifier) Verify(ctx context.Context, platform string, evidence json.RawMessage, params localverify.Params) (*teetypes.VerificationResult, error) {
	result, _, err := verifyLocally(ctx, platform, evidence, params)
	return result, err
}

// caEvidence reads the router's relay of its Trust Authority's mesh CA
// evidence.
func (r *logReader) caEvidence(ctx context.Context) (taha.CAEvidence, error) {
	url := r.base + caEvidencePath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return taha.CAEvidence{}, err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return taha.CAEvidence{}, &connectError{err: fmt.Errorf("GET %s: %w", url, err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return taha.CAEvidence{}, &cdschain.Error{Code: cdschain.CodeEvidenceInvalid, Err: fmt.Errorf("GET %s answered %d: the cluster serves no Trust Authority evidence", url, resp.StatusCode)}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCAEvidenceBytes+1))
	if err != nil {
		return taha.CAEvidence{}, &connectError{err: fmt.Errorf("GET %s: %w", url, err)}
	}
	var e taha.CAEvidence
	if len(data) > maxCAEvidenceBytes {
		err = fmt.Errorf("more than %d bytes", maxCAEvidenceBytes)
	} else {
		err = cdschain.DecodeStrict(data, &e)
	}
	if err != nil {
		return taha.CAEvidence{}, &cdschain.Error{Code: cdschain.CodeEvidenceInvalid, Err: fmt.Errorf("GET %s: %w", url, err)}
	}
	return e, nil
}
