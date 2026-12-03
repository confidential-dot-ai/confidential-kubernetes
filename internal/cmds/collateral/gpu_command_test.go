package collateral

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
)

func checkEnrolledQuote(ctx context.Context, quotePath, generationPath string, w io.Writer) error {
	return checkEnrolledQuoteWithGPU(ctx, quotePath, generationPath, gpuFlags{}, w)
}

func TestPrepareAndCheckWithGPUEvidence(t *testing.T) {
	quote, err := os.ReadFile(enrolledQuote)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	evPath := writeEnrolledGPUJSON(t, work, quote)
	logPath := filepath.Join(work, "calls.log")
	checkedGenPath := filepath.Join(work, "checked-gen.json")

	recordJSON, err := json.Marshal(map[string]any{
		"objects": []map[string]any{
			{"url": testRIMURL, "body": base64.StdEncoding.EncodeToString([]byte(`{"rim":"ok"}`))},
			{"url": testStatusURL, "body": base64.StdEncoding.EncodeToString([]byte{0x30, 0x03})},
		},
		"ueids": []string{"200", "100"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tool := writeFakeGPUTool(t, `
		echo "$1" >> "`+logPath+`"
		if [[ "$1" == "record" ]]; then
			cat <<'EOF'
`+string(recordJSON)+`
EOF
		else
			cp "$3" "`+checkedGenPath+`"
			echo '{"ueids":["200","100"]}'
		fi
	`)

	intel := recordedIntel(t)
	clockReads := 0
	connected := preparation{
		intel: &http.Client{
			Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				if clockReads >= 2 {
					t.Errorf("fetched %s after stamp", r.URL)
				}
				return intel.Transport.RoundTrip(r)
			}),
		},
		now: func() time.Time {
			clockReads++
			if clockReads == 2 {
				calls, _ := os.ReadFile(logPath)
				if strings.TrimSpace(string(calls)) != "record" {
					t.Errorf("stamped before record finished: calls=%q", string(calls))
				}
			}
			return recordedDay
		},
		gpu: gpuFlags{evidencePath: evPath, toolPath: tool},
	}

	out := filepath.Join(work, "generation.json")
	var prepared bytes.Buffer
	if err := connected.run(t.Context(), enrolledQuote, out, &prepared); err != nil {
		t.Fatal(err)
	}
	if clockReads != 2 {
		t.Fatalf("clockReads = %d, want 2", clockReads)
	}
	if calls, _ := os.ReadFile(logPath); strings.TrimSpace(string(calls)) != "record\ncheck" {
		t.Fatalf("tool calls = %q, want record then check", string(calls))
	}
	written, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	checkedBytes, err := os.ReadFile(checkedGenPath)
	if err != nil || !bytes.Equal(written, checkedBytes) {
		t.Fatalf("check did not receive exact written bytes (err=%v)", err)
	}
	parsed, err := generation.Parse(written)
	if err != nil || len(parsed.Objects) != 6 {
		t.Fatalf("Parse = %d objects, %v", len(parsed.Objects), err)
	}

	digest := sha256.Sum256(written)
	wantStdout := "enrolled GPU 100\nenrolled GPU 200\ngeneration " + hex.EncodeToString(digest[:]) + " prepared at 2026-10-16T00:00:01Z\n"
	if prepared.String() != wantStdout {
		t.Fatalf("prepare stdout = %q, want %q", prepared.String(), wantStdout)
	}

	// check via cobra flags and C8S_GPU_TOOL matches prepare byte for byte.
	t.Setenv(gpuToolEnv, tool)
	var checked bytes.Buffer
	cmd := NewCmd()
	cmd.SetOut(&checked)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"check", enrolledQuote, out, "--gpu-evidence", evPath})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if checked.String() != wantStdout {
		t.Fatalf("check stdout = %q, want %q", checked.String(), wantStdout)
	}

	// check without --gpu-evidence still accepts a GPU generation.
	var intelOnly bytes.Buffer
	if err := checkEnrolledQuote(t.Context(), enrolledQuote, out, &intelOnly); err != nil {
		t.Fatal(err)
	}
	wantIntel := "generation " + hex.EncodeToString(digest[:]) + " prepared at 2026-10-16T00:00:01Z\n"
	if intelOnly.String() != wantIntel {
		t.Fatalf("intel-only check = %q, want %q", intelOnly.String(), wantIntel)
	}
}

func TestGPUCommandRefusalsLeaveNoFile(t *testing.T) {
	quote, err := os.ReadFile(enrolledQuote)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	evPath := writeEnrolledGPUJSON(t, work, quote)
	dummyTool := writeFakeGPUTool(t, `exit 0`)

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"prepare", enrolledQuote, filepath.Join(work, "a.json"), "--gpu-tool", dummyTool}, "--gpu-tool requires --gpu-evidence"},
		{[]string{"check", enrolledQuote, filepath.Join(work, "a.json"), "--gpu-tool", dummyTool}, "--gpu-tool requires --gpu-evidence"},
		{[]string{"prepare", enrolledQuote, filepath.Join(work, "a.json"), "--gpu-evidence", ""}, "--gpu-evidence must not be empty"},
		{[]string{"check", enrolledQuote, filepath.Join(work, "a.json"), "--gpu-evidence", ""}, "--gpu-evidence must not be empty"},
		{[]string{"check", enrolledQuote, filepath.Join(work, "a.json"), "--gpu-evidence", evPath, "--gpu-tool", ""}, "--gpu-tool must not be empty"},
	} {
		cmd := NewCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(tc.args)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: got %v, want %q", tc.args, err, tc.want)
		}
	}

	if _, err := attachGPUFlags(reviewedSNPInputs{}, true, gpuFlags{evidencePath: evPath}); err == nil || !strings.Contains(err.Error(), "not supported with --amd-collateral") {
		t.Fatalf("amd + gpu-evidence = %v", err)
	}
	if _, err := attachGPUFlags(reviewedSNPInputs{}, true, gpuFlags{}); err != nil {
		t.Fatalf("amd without gpu flags = %v", err)
	}

	// check --gpu-evidence prints nothing when quote mismatches or GPU check fails.
	validGen := filepath.Join(work, "valid-gen.json")
	if err := prepareOnRecordedDay(t, recordedDay, validGen); err != nil {
		t.Fatal(err)
	}
	otherQuote := append([]byte(nil), quote...)
	otherQuote[0] ^= 0xff
	mismatchEv := writeEnrolledGPUJSON(t, t.TempDir(), otherQuote)
	for name, args := range map[string][]string{
		"check quote mismatch": {"check", enrolledQuote, validGen, "--gpu-evidence", mismatchEv, "--gpu-tool", dummyTool},
		"check tool failure":   {"check", enrolledQuote, validGen, "--gpu-evidence", evPath, "--gpu-tool", writeFakeGPUTool(t, `echo chk-fail >&2; exit 1`)},
	} {
		var stdout bytes.Buffer
		cmd := NewCmd()
		cmd.SilenceUsage = true
		cmd.SetOut(&stdout)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil {
			t.Errorf("%s: unexpectedly succeeded", name)
		}
		if stdout.Len() != 0 {
			t.Errorf("%s: wrote stdout %q", name, stdout.String())
		}
	}

	// Quote mismatch fails before contacting Intel or invoking the tool.
	intelCalls := 0
	toolLog := filepath.Join(work, "ran.log")
	outDir := t.TempDir()
	p := preparation{
		intel: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			intelCalls++
			return nil, os.ErrInvalid
		})},
		now: clockReading(recordedDay, recordedDay),
		gpu: gpuFlags{evidencePath: mismatchEv, toolPath: writeFakeGPUTool(t, `echo x >> "`+toolLog+`"`)},
	}
	if err := p.run(t.Context(), enrolledQuote, filepath.Join(outDir, "gen.json"), io.Discard); err == nil {
		t.Fatal("accepted mismatched GPU evidence quote")
	}
	if intelCalls != 0 {
		t.Fatalf("mismatched quote made %d Intel requests", intelCalls)
	}
	if _, err := os.Stat(toolLog); err == nil {
		t.Fatal("mismatched quote invoked GPU tool")
	}
	if entries, _ := os.ReadDir(outDir); len(entries) != 0 {
		t.Fatalf("left files in outDir: %v", entries)
	}

	// Tool failures, UEID drift, and >1 MiB cap leave outDir empty.
	hugeBody := base64.StdEncoding.EncodeToString(make([]byte, generation.MaxBytes))
	for name, tc := range map[string]struct{ script, want string }{
		"record fails":   {`echo rec-err >&2; exit 1`, "rec-err"},
		"check fails":    {`if [[ "$1" == record ]]; then echo '{"objects":[{"url":"` + testRIMURL + `","body":"AQ=="}],"ueids":["100"]}'; else echo chk-err >&2; exit 1; fi`, "chk-err"},
		"ueid mismatch":  {`if [[ "$1" == record ]]; then echo '{"objects":[{"url":"` + testRIMURL + `","body":"AQ=="}],"ueids":["100"]}'; else echo '{"ueids":["200"]}'; fi`, "UEIDs changed"},
		"over 1 MiB cap": {`if [[ "$1" == record ]]; then printf '{"objects":[{"url":"` + testRIMURL + `","body":"%s"}],"ueids":["100"]}\n' '` + hugeBody + `'; else echo reached-check >&2; exit 7; fi`, "over the"},
	} {
		caseDir := t.TempDir()
		prep := preparation{
			intel: recordedIntel(t),
			now:   clockReading(recordedDay, recordedDay),
			gpu:   gpuFlags{evidencePath: evPath, toolPath: writeFakeGPUTool(t, tc.script)},
		}
		err := prep.run(t.Context(), enrolledQuote, filepath.Join(caseDir, "gen.json"), io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s = %v, want %q", name, err, tc.want)
		}
		if entries, _ := os.ReadDir(caseDir); len(entries) != 0 {
			t.Errorf("%s left files: %v", name, entries)
		}
	}
}
