package verify

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
)

const tdxFixtureReportData = "b8b9e582d1efb326120f7215e75a2ac2327da81aa5b44209f69460ae5af99e00"

func tdxFixtureConfig(output string, statuses ...string) config {
	return config{
		fromFile:       "testdata/tdx-evidence.json",
		expectedRDHex:  tdxFixtureReportData,
		output:         output,
		timeout:        time.Second,
		tdxTCBStatuses: statuses,
	}
}

type stubSource func(context.Context, string, json.RawMessage, localverify.Params) (*teetypes.VerificationResult, *time.Time, error)

func (stub stubSource) Verify(ctx context.Context, platform string, evidence json.RawMessage, p localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
	return stub(ctx, platform, evidence, p)
}

// stubVerifyLocally verifies with stub, whichever collateral source the run selects.
func stubVerifyLocally(t *testing.T, stub stubSource) {
	t.Helper()
	prev := collateralSourceOf
	collateralSourceOf = func([]byte) (localverify.CollateralSource, error) { return stub, nil }
	t.Cleanup(func() { collateralSourceOf = prev })
}

// fileHolding writes content to a new file and returns its path.
func fileHolding(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func tdxResultWithStatus(status teetypes.TdxTcbStatus) *teetypes.VerificationResult {
	return &teetypes.VerificationResult{
		SignatureValid:  true,
		Platform:        teetypes.PlatformTDX,
		ReportDataMatch: teetypes.Ptr(true),
		Claims:          teetypes.Claims{LaunchDigest: strings.Repeat("ab", 48), TCB: teetypes.TcbInfo{Type: "Tdx"}},
		TCBStatus: &teetypes.DcapVerificationStatus{
			TCBStatus:   status,
			FMSPC:       "b0c06f000000",
			AdvisoryIDs: []string{"INTEL-SA-01192"},
		},
	}
}

func runVerify(t *testing.T, ctx context.Context, cfg config) (int, Outcome, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(ctx, cfg, &out, &errOut)
	var oc Outcome
	if cfg.output == "json" && out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &oc); err != nil {
			t.Fatalf("decode verdict: %v\n%s", err, out.String())
		}
	}
	return code, oc, out.String() + errOut.String()
}

func TestTDXTCBStatus(t *testing.T) {
	expires := time.Date(2026, time.December, 17, 21, 30, 1, 0, time.UTC)

	t.Run("an accepted status is reported with the collateral expiry", func(t *testing.T) {
		stubVerifyLocally(t, func(_ context.Context, _ string, _ json.RawMessage, p localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
			if !slices.Equal(p.TDXTCBStatuses, []teetypes.TdxTcbStatus{teetypes.TdxUpToDate}) {
				t.Errorf("engine asked for statuses %v, want [UpToDate]", p.TDXTCBStatuses)
			}
			return tdxResultWithStatus(teetypes.TdxUpToDate), &expires, nil
		})
		code, oc, _ := runVerify(t, context.Background(), tdxFixtureConfig("json"))
		if code != exitVerified || !oc.Verified {
			t.Fatalf("exit %d, verdict %+v; want verified", code, oc)
		}
		if oc.TDXTCBStatus != "UpToDate" || oc.TDXCollateralExpiresAt == nil || !oc.TDXCollateralExpiresAt.Equal(expires) {
			t.Fatalf("tdx_tcb_status %q, expiry %v; want UpToDate expiring %s", oc.TDXTCBStatus, oc.TDXCollateralExpiresAt, expires)
		}
		if !slices.Equal(oc.TDXAdvisoryIDs, []string{"INTEL-SA-01192"}) || slices.Contains(oc.Warnings, tdxTCBUncheckedWarning) {
			t.Fatalf("advisories %v, warnings %v", oc.TDXAdvisoryIDs, oc.Warnings)
		}

		_, _, text := runVerify(t, context.Background(), tdxFixtureConfig("text", "UpToDate"))
		if !strings.Contains(text, "Intel TCB:    UpToDate (Intel PCS collateral, expires 2026-12-17T21:30:01Z)") {
			t.Fatalf("text verdict does not report the Intel TCB status:\n%s", text)
		}
	})

	t.Run("a generation names the collateral source", func(t *testing.T) {
		stubVerifyLocally(t, func(context.Context, string, json.RawMessage, localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
			return tdxResultWithStatus(teetypes.TdxUpToDate), &expires, nil
		})
		cfg := tdxFixtureConfig("text")
		cfg.collateral = fileHolding(t, testutil.GenerationFile)
		_, _, text := runVerify(t, context.Background(), cfg)
		if !strings.Contains(text, "Intel TCB:    UpToDate (offline generation, Intel objects current until 2026-12-17T21:30:01Z)") {
			t.Fatalf("text verdict does not name the generation:\n%s", text)
		}
	})

	t.Run("a status outside the accepted set fails the verdict", func(t *testing.T) {
		stubVerifyLocally(t, func(context.Context, string, json.RawMessage, localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
			return nil, nil, errors.New("tdx: platform TCB status OutOfDate is not accepted (accepted: [UpToDate])")
		})
		code, oc, _ := runVerify(t, context.Background(), tdxFixtureConfig("json", "UpToDate"))
		if code != exitFailed || oc.Verified || !strings.Contains(oc.Error, "OutOfDate is not accepted") || oc.TDXTCBStatus != "" {
			t.Fatalf("exit %d, verdict %+v; want a failed verdict naming OutOfDate", code, oc)
		}
	})

	t.Run("an online check requires the signed expiry", func(t *testing.T) {
		stubVerifyLocally(t, func(context.Context, string, json.RawMessage, localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
			return tdxResultWithStatus(teetypes.TdxUpToDate), nil, nil
		})
		code, oc, _ := runVerify(t, context.Background(), tdxFixtureConfig("json"))
		if code != exitFailed || oc.Verified || !strings.Contains(oc.Error, "collateral expiry") {
			t.Fatalf("exit %d, verdict %+v; want a missing expiry rejection", code, oc)
		}
	})

	t.Run("collateral that cannot be fetched exits 3", func(t *testing.T) {
		stubVerifyLocally(t, func(context.Context, string, json.RawMessage, localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
			return nil, nil, &localverify.CollateralError{Err: errors.New("fetch Intel PCS collateral: connection refused")}
		})
		code, _, text := runVerify(t, context.Background(), tdxFixtureConfig("json", "UpToDate"))
		if code != exitNoEvidence || !strings.Contains(text, "could not fetch verification collateral") {
			t.Fatalf("exit %d, output %q; want exit 3", code, text)
		}
	})

	t.Run("SEV-SNP evidence refuses the policy", func(t *testing.T) {
		stubVerifyLocally(t, func(context.Context, string, json.RawMessage, localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
			return &teetypes.VerificationResult{SignatureValid: true, Platform: teetypes.PlatformSNP, ReportDataMatch: teetypes.Ptr(true)}, nil, nil
		})
		code, oc, _ := runVerify(t, context.Background(), tdxFixtureConfig("json", "UpToDate"))
		if code != exitFailed || !strings.Contains(oc.Error, "--tdx-tcb-status is set but the evidence platform is \"snp\"") {
			t.Fatalf("exit %d, verdict %+v; want a policy error", code, oc)
		}
	})

	t.Run("an invalid status is a usage error", func(t *testing.T) {
		for _, status := range []string{"Revoked", "uptodate"} {
			if code, _, text := runVerify(t, context.Background(), tdxFixtureConfig("json", status)); code != exitUsage || !strings.Contains(text, "--tdx-tcb-status") {
				t.Errorf("--tdx-tcb-status %s: exit %d, output %q; want a usage error", status, code, text)
			}
		}
	})

	t.Run("offline mode cannot also require an Intel status", func(t *testing.T) {
		cfg := tdxFixtureConfig("json", "UpToDate")
		cfg.tdxOffline = true
		if code, _, text := runVerify(t, context.Background(), cfg); code != exitUsage || !strings.Contains(text, "--tdx-offline excludes") {
			t.Fatalf("exit %d, output %q; want a conflicting-flags error", code, text)
		}
	})

	t.Run("online mode requires a bounded timeout", func(t *testing.T) {
		for _, timeout := range []time.Duration{0, -time.Second} {
			cfg := tdxFixtureConfig("json")
			cfg.timeout = timeout
			if code, _, text := runVerify(t, context.Background(), cfg); code != exitUsage || !strings.Contains(text, "positive --timeout") {
				t.Fatalf("timeout %s: exit %d, output %q; want a usage error", timeout, code, text)
			}
		}
	})
}

func TestTDXTCBStatusRealEngine(t *testing.T) {
	t.Run("the default Intel policy leaves SNP verification unchanged", func(t *testing.T) {
		code, oc, text := runVerify(t, context.Background(), config{
			fromFile:      "testdata/azsnp-evidence-v1.json",
			expectedRDHex: hex.EncodeToString([]byte("challenge")),
			timeout:       time.Second,
			output:        "json",
		})
		if code != exitVerified || !oc.Verified || oc.Platform != "az-snp" || oc.TDXTCBStatus != "" {
			t.Fatalf("exit %d, output %s; want an SNP pass without an Intel status", code, text)
		}
	})

	t.Run("explicit offline mode verifies without Intel status and warns", func(t *testing.T) {
		cfg := tdxFixtureConfig("json")
		cfg.tdxOffline = true
		code, oc, _ := runVerify(t, context.Background(), cfg)
		if code != exitVerified || !oc.Verified || oc.Platform != "tdx" {
			t.Fatalf("exit %d, verdict %+v; want an offline TDX pass", code, oc)
		}
		if oc.TDXTCBStatus != "" || !slices.Contains(oc.Warnings, tdxTCBUncheckedWarning) {
			t.Fatalf("tdx_tcb_status %q, warnings %v; want no status and the unchecked warning", oc.TDXTCBStatus, oc.Warnings)
		}
	})

	t.Run("an unreachable PCS exits 3", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		start := time.Now()
		code, _, text := runVerify(t, ctx, tdxFixtureConfig("json"))
		if code != exitNoEvidence || !strings.Contains(text, "Intel PCS collateral") {
			t.Fatalf("exit %d, output %q; want exit 3 naming Intel PCS", code, text)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("cancelled fetch took %s", elapsed)
		}
	})
}

func TestVerifyRequiresTheGenerationItIsGiven(t *testing.T) {
	cfg := tdxFixtureConfig("json")
	cfg.collateral = "missing-generation"
	code, oc, text := runVerify(t, t.Context(), cfg)
	if code == exitVerified || oc.Verified {
		t.Fatalf("exit %d, verified %t; want a refusal", code, oc.Verified)
	}
	if !strings.Contains(text, cfg.collateral) {
		t.Fatalf("output %s; want a failure to read the generation file", text)
	}
}

func TestVerifyBindsTheCollateralFlag(t *testing.T) {
	cmd := NewCmd(Defaults{})
	if err := cmd.ParseFlags([]string{"--collateral="}); err == nil {
		t.Fatal("an explicitly empty generation file must not fall back to Intel's services")
	}
}

func TestVerifySelectsItsCollateralSourceFromThePins(t *testing.T) {
	var selectedWith []byte
	prev := collateralSourceOf
	collateralSourceOf = func(generationFile []byte) (localverify.CollateralSource, error) {
		selectedWith = generationFile
		return prev(generationFile)
	}
	t.Cleanup(func() { collateralSourceOf = prev })
	offlineLaunchFile := "schemaVersion: c8s-ta/v1\ncollateral: " + strconv.Quote(testutil.GenerationFile)
	cfg := config{
		kind:               "ta",
		measurementsConfig: fileHolding(t, testutil.TDXTAPinDocument(testutil.TestMeasurement, offlineLaunchFile)),
	}
	plan, err := buildPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.collateral.offline || string(selectedWith) != testutil.GenerationFile {
		t.Fatalf("offline %t, source selected with %q; want the pinned generation", plan.collateral.offline, selectedWith)
	}
	cfg.tdxOffline = true
	if _, err := buildPolicy(cfg); err == nil || !strings.Contains(err.Error(), "--tdx-offline skips the Intel TCB status check") {
		t.Fatalf("--tdx-offline with a pinned generation: %v", err)
	}
}

func TestTDXMissingStatusDiagnostic(t *testing.T) {
	assertMissingStatusDiagnostic(t, plannedCollateral{}, "online TDX verification requires a verified Intel TCB status and collateral expiry")
	assertMissingStatusDiagnostic(t, plannedCollateral{offline: true}, "offline TDX verification requires a verified Intel TCB status and collateral expiry")
}

func assertMissingStatusDiagnostic(t *testing.T, collateral plannedCollateral, want string) {
	t.Helper()
	oc := Outcome{
		Platform: "tdx",
		Verified: true,
	}
	applyTDXTCBStatus(&oc, &teetypes.VerificationResult{}, nil, config{}, collateral)
	if oc.Verified || oc.Error != want {
		t.Errorf("offline %t: verified %v, error %q, want %q", collateral.offline, oc.Verified, oc.Error, want)
	}
}

func TestVerifyPassesIntelCollateralMirror(t *testing.T) {
	var got string
	stubVerifyLocally(t, func(_ context.Context, _ string, _ json.RawMessage, p localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
		got = p.IntelCollateralMirror
		return nil, nil, errors.New("stop")
	})

	t.Setenv(envIntelCollateralMirror, "http://10.0.0.10:8455")
	runVerify(t, t.Context(), tdxFixtureConfig("json"))
	if got != "http://10.0.0.10:8455" {
		t.Fatalf("mirror from the environment = %q", got)
	}

	cfg := tdxFixtureConfig("json")
	cfg.intelCollateralMirror = "https://mirror.example"
	runVerify(t, t.Context(), cfg)
	if got != "https://mirror.example" {
		t.Fatalf("the flag must override the environment, got %q", got)
	}

	cfg.intelCollateralMirror = "http://user:pass@mirror.example"
	code, _, text := runVerify(t, t.Context(), cfg)
	if code != exitUsage || !strings.Contains(text, "--intel-collateral-mirror") {
		t.Fatalf("exit %d, output %s; want a refused mirror", code, text)
	}
}
