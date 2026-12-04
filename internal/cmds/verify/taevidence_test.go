package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// The Trust Authority's evidence names the log's mesh CA key only when it
// binds the genesis key, is recent, and verifies against an accepted build
// whose image the client accepts.
func TestCheckTAEvidence(t *testing.T) {
	f := newPinFixture(t, teetypes.FamilyTDX)
	now := time.Now()
	taLaunchFile := []byte("schemaVersion: c8s-ta/v1")
	releaseImages := writeTAImages(t, testutil.TestMeasurement)
	type input struct {
		evidence taha.CAEvidence
		status   int
		images   string
		verify   error
		// launchFile is the file the evidence binds.
		launchFile []byte
	}
	base := func() input {
		return input{
			evidence: taha.CAEvidence{Cluster: "lane", CAKey: keyPEM(t, f.ca), IssuedAt: now.Add(-time.Minute).Unix(), Evidence: snpEnvelope(t)},
			status:   http.StatusOK,
			images:   releaseImages,

			launchFile: taLaunchFile,
		}
	}
	tests := []struct {
		name string
		edit func(*input)
		want cdschain.Code
	}{
		{name: "verified", edit: func(*input) {}},
		{name: "another_ca_key", edit: func(in *input) { in.evidence.CAKey = keyPEM(t, newKey(t, f.ca.Curve)) }, want: cdschain.CodeWrongCA},
		{name: "another_cluster", edit: func(in *input) { in.evidence.Cluster = "other" }, want: cdschain.CodeEvidenceInvalid},
		{name: "too_old", edit: func(in *input) { in.evidence.IssuedAt = now.Add(-time.Hour).Unix() }, want: cdschain.CodeEvidenceInvalid},
		{name: "from_the_future", edit: func(in *input) { in.evidence.IssuedAt = now.Add(time.Hour).Unix() }, want: cdschain.CodeEvidenceInvalid},
		{name: "image_not_accepted", edit: func(in *input) { in.images = writeTAImages(t, testMRTD) }, want: cdschain.CodeEvidenceInvalid},
		{name: "another_launch_file", edit: func(in *input) { in.launchFile = []byte("schemaVersion: c8s-ta/v1\nother: true") }, want: cdschain.CodeEvidenceInvalid},
		{name: "evidence_fails", edit: func(in *input) { in.verify = errors.New("report data mismatch") }, want: cdschain.CodeEvidenceInvalid},
		{name: "none_served", edit: func(in *input) { in.status = http.StatusNotFound }, want: cdschain.CodeEvidenceInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := base()
			tt.edit(&in)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != caEvidencePath || in.status != http.StatusOK {
					w.WriteHeader(in.status)
					return
				}
				_ = json.NewEncoder(w).Encode(in.evidence)
			}))
			t.Cleanup(srv.Close)
			stubVerifyLocally(t, func(_ context.Context, _ string, _ json.RawMessage, params localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
				key, err := cdschain.ParseCAKey([]byte(in.evidence.CAKey))
				if err != nil {
					return nil, nil, err
				}
				want, _ := taha.MeshCAReportData(in.evidence.Cluster, key, in.evidence.IssuedAt)
				if in.verify != nil || !bytes.Equal(params.ExpectedReportData, want) {
					return nil, nil, errors.Join(in.verify, errors.New("the evidence binds other report data"))
				}
				hostData := runtimemeasure.HostData(in.launchFile)
				return &teetypes.VerificationResult{
					SignatureValid: true, Platform: teetypes.PlatformSNP, ReportDataMatch: teetypes.Ptr(true),
					Claims: teetypes.Claims{LaunchDigest: testutil.TestMeasurement, InitData: hostData[:]},
				}, nil, nil
			})
			report := &PolicyLogReport{}
			logs := &logReader{client: srv.Client(), base: srv.URL}
			cfg := config{taImages: in.images, taEvidenceMaxAge: 30 * time.Minute}
			err := checkTAEvidence(t.Context(), cfg, logs, f.log, report, now)
			if got := cdschain.CodeOf(err); got != tt.want || (tt.want == "") != (err == nil) {
				t.Fatalf("checkTAEvidence() = %v, want code %q", err, tt.want)
			}
			if err == nil && report.TAEvidence == "" {
				t.Error("a verified run reports nothing about the Trust Authority evidence")
			}
		})
	}
}

// writeTAImages writes a --ta-images file naming one SEV-SNP Trust Authority
// image by its launch measurement.
func writeTAImages(t *testing.T, measurement string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ta-images.json")
	doc := `{"schema_version":"2","tee":"sev-snp","measurements":[{"name":"ta","measurement":"` + measurement + `"}]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func snpEnvelope(t *testing.T) []byte {
	t.Helper()
	data, err := json.Marshal(teetypes.AttestationEvidence{Platform: teetypes.PlatformSNP, Evidence: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// --ta-images verifies against the log with no pin: a run reads the log, then
// fails without the Trust Authority's evidence.
func TestRunWithTAImagesNeedsNoPin(t *testing.T) {
	f := newPinFixture(t, teetypes.FamilyTDX)
	srv := logServer(t, f, http.StatusOK)
	var out, errOut bytes.Buffer
	cfg := config{url: srv.URL, taImages: writeTAImages(t, testutil.TestMeasurement), taEvidenceMaxAge: time.Minute, timeout: 5 * time.Second, output: "json"}
	if got := run(context.Background(), cfg, &out, &errOut); got != exitFailed {
		t.Fatalf("run() = %d, want %d: %s %s", got, exitFailed, out.String(), errOut.String())
	}
	var oc Outcome
	if err := json.Unmarshal(out.Bytes(), &oc); err != nil {
		t.Fatal(err)
	}
	if oc.PolicyLog == nil || oc.PolicyLog.Pin != "none" || oc.PolicyLog.Code != string(cdschain.CodeEvidenceInvalid) || oc.PolicyLog.Head == "" {
		t.Errorf("policy log report = %+v, want the log verified without a pin and evidence_invalid", oc.PolicyLog)
	}
}
