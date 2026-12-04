package verify

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
)

// caEvidence is mesh CA evidence of f's Trust Authority at f's head.
func (f *pinFixture) caEvidence() published.CAEvidence {
	head := f.head()
	return published.CAEvidence{
		Cluster:  "lane",
		CACert:   string(certutil.EncodeCertPEM(f.caCert.Raw)),
		Genesis:  f.entries[0].Hash(),
		Head:     published.HeadRef{Seq: head.Seq, Hash: head.Hash},
		IssuedAt: time.Now().Add(-time.Minute).Unix(),
		Evidence: []byte(`{"platform":"snp","evidence":{}}`),
	}
}

// stubTAEvidence accepts evidence that binds e at its issue time, as a Trust
// Authority of the accepted image launched with launchFile.
func stubTAEvidence(t *testing.T, e *published.CAEvidence, ca *ecdsa.PublicKey, launchFile string) {
	stubVerifyLocally(t, func(_ context.Context, _ string, _ json.RawMessage, params localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
		want, _ := published.ReportData("lane", ca, e.Genesis, e.Head, e.IssuedAt)
		if string(params.ExpectedReportData) != string(want) {
			return nil, nil, errors.New("the evidence binds other report data")
		}
		hostData := runtimemeasure.HostData([]byte(launchFile))
		return &teetypes.VerificationResult{SignatureValid: true, Platform: teetypes.PlatformSNP, ReportDataMatch: teetypes.Ptr(true),
			Claims: teetypes.Claims{LaunchDigest: testutil.TestMeasurement, InitData: hostData[:]}}, nil, nil
	})
}

// caEvidenceServer publishes f's log and e, nil for none, and returns a
// reader that holds the whole log.
func caEvidenceServer(t *testing.T, f *pinFixture, e *published.CAEvidence) *logReader {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == published.CAEvidencePath && e != nil:
			_ = json.NewEncoder(w).Encode(e)
		case r.URL.Path == published.LogPath:
			var from int
			_, _ = fmt.Sscan(r.URL.Query().Get("from"), &from)
			_, _ = w.Write(f.logPage(from))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	logs := &logReader{get: publishedGetter(config{timeout: 5 * time.Second}), base: srv.URL, verifier: cdschain.NewVerifier(f.pin)}
	if err := logs.read(t.Context()); err != nil {
		t.Fatal(err)
	}
	return logs
}

// --ta-images holds the Trust Authority's mesh CA evidence to the verified
// log and the images the client accepts; each row breaks one rule.
func TestCheckTAEvidence(t *testing.T) {
	tests := []struct {
		name       string
		edit       func(*testing.T, *published.CAEvidence)
		images     string
		launchFile string
		want       string
	}{
		{name: "holds"},
		{name: "another_ca_cert", edit: func(t *testing.T, e *published.CAEvidence) {
			e.CACert = string(certutil.EncodeCertPEM(newPinFixture(t, teetypes.FamilyTDX).caCert.Raw))
		}, want: "CA certificate of another key"},
		{name: "extra_ca_cert", edit: func(t *testing.T, e *published.CAEvidence) {
			e.CACert += string(certutil.EncodeCertPEM(newPinFixture(t, teetypes.FamilyTDX).caCert.Raw))
		}, want: "exactly one CA certificate"},
		{name: "too_old", edit: func(_ *testing.T, e *published.CAEvidence) { e.IssuedAt = time.Now().Add(-time.Hour).Unix() }, want: "more than 30m0s"},
		{name: "other_cluster", edit: func(_ *testing.T, e *published.CAEvidence) { e.Cluster = "other" }, want: "of cluster"},
		{name: "other_genesis", edit: func(_ *testing.T, e *published.CAEvidence) { e.Genesis = cdschain.Hash{9} }, want: "names genesis"},
		{name: "head_not_held", edit: func(_ *testing.T, e *published.CAEvidence) { e.Head.Seq = 99 }, want: "does not hold the head"},
		{name: "image_not_accepted", images: testMRTD, want: "no Trust Authority build"},
		{name: "another_launch_file", launchFile: "other", want: "Trust Authority's evidence"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newPinFixture(t, teetypes.FamilyTDX)
			e := f.caEvidence()
			if tt.edit != nil {
				tt.edit(t, &e)
			}
			launchFile, measurement := pinTALaunchFile, testutil.TestMeasurement
			if tt.launchFile != "" {
				launchFile = tt.launchFile
			}
			if tt.images != "" {
				measurement = tt.images
			}
			stubTAEvidence(t, &e, &f.ca.PublicKey, launchFile)
			images, err := loadTAImages(writeTAImages(t, measurement))
			if err != nil {
				t.Fatal(err)
			}
			_, err = checkTAEvidence(t.Context(), config{timeout: 5 * time.Second}, caEvidenceServer(t, f, &e), f.log, images)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("checkTAEvidence() = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) || cdschain.CodeOf(err) != cdschain.CodeEvidenceInvalid {
				t.Fatalf("checkTAEvidence() = %v, want %s naming %q", err, cdschain.CodeEvidenceInvalid, tt.want)
			}
		})
	}
}

// Evidence of a head written after the client read the log has the client
// read the rest of the log; another hash at that head still fails.
func TestCheckTAEvidenceReadsTheLogOn(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*published.CAEvidence)
		want string
	}{
		{name: "newer_head"},
		{name: "newer_head_of_another_chain", edit: func(e *published.CAEvidence) { e.Head.Hash = cdschain.Hash{9} }, want: "does not hold the head"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newPinFixture(t, teetypes.FamilyTDX)
			e := f.caEvidence()
			if tt.edit != nil {
				tt.edit(&e)
			}
			stubTAEvidence(t, &e, &f.ca.PublicKey, pinTALaunchFile)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case published.CAEvidencePath:
					_ = json.NewEncoder(w).Encode(e)
				case published.LogPath:
					var from int
					_, _ = fmt.Sscan(r.URL.Query().Get("from"), &from)
					_, _ = w.Write(f.logPage(from))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(srv.Close)
			// The client read the log up to seq 3; the evidence names seq 4.
			read, _ := json.Marshal(cdschain.Page{V: cdschain.Version, Cluster: "lane", Head: cdschain.PageHead{Seq: 3, Hash: f.entries[3].Hash()}, Entries: f.entries[:4]})
			logs := &logReader{get: publishedGetter(config{timeout: 5 * time.Second}), base: srv.URL, verifier: cdschain.NewVerifier(f.pin)}
			if err := logs.verifier.AddPage(read); err != nil {
				t.Fatal(err)
			}
			l, err := logs.verifier.Log()
			if err != nil {
				t.Fatal(err)
			}
			images, err := loadTAImages(writeTAImages(t, testutil.TestMeasurement))
			if err != nil {
				t.Fatal(err)
			}
			got, err := checkTAEvidence(t.Context(), config{timeout: 5 * time.Second}, logs, l, images)
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("checkTAEvidence() = %v, want %q", err, tt.want)
			}
			if tt.want == "" && got.Head.Seq != e.Head.Seq {
				t.Errorf("checkTAEvidence() checked against head %d, want the evidence's %d", got.Head.Seq, e.Head.Seq)
			}
		})
	}
}

// A router that publishes no mesh CA evidence fails the run as one that gave
// no evidence.
func TestCheckTAEvidenceUnpublished(t *testing.T) {
	f := newPinFixture(t, teetypes.FamilyTDX)
	images, err := loadTAImages(writeTAImages(t, testutil.TestMeasurement))
	if err != nil {
		t.Fatal(err)
	}
	_, err = checkTAEvidence(t.Context(), config{timeout: 5 * time.Second}, caEvidenceServer(t, f, nil), f.log, images)
	if !isConnectError(err) {
		t.Fatalf("checkTAEvidence() = %v, want a connect error", err)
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
