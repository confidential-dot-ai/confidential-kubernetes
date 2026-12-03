package collateral

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
)

const (
	amdFixtures     = "../../localverify/testdata/"
	genoaEvidence   = amdFixtures + "snp-evidence-genoa.json"
	vcek27Fixture   = amdFixtures + "amd/vcek_genoa_27_27.der"
	genoaCRLFixture = amdFixtures + "amd/amd_crl_genoa.der"
	reportDataAt    = 0x50
	chipIDAt        = 0x1a0
)

// crlDay is within the recorded Genoa CRL's window and the VCEK's validity.
var crlDay = time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)

const genoaMinTCB = `{"Genoa":{"bootloader":10,"tee":0,"snp":27,"microcode":27}}`

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func write(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// enrolledReport is the fixture chip's report at TCB 10.0.27.27.
func enrolledReport(t *testing.T) []byte {
	t.Helper()
	var envelope struct {
		Evidence struct {
			AttestationReport string `json:"attestation_report"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(mustRead(t, genoaEvidence), &envelope); err != nil {
		t.Fatal(err)
	}
	report, err := base64.StdEncoding.DecodeString(envelope.Evidence.AttestationReport)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// operatorFiles writes reviewed inputs for the fixture report: its chip as the inventory.
type operatorFiles struct {
	dir                           string
	minTCB, inventory, enrollment string
}

func newOperatorFiles(t *testing.T) operatorFiles {
	t.Helper()
	dir := t.TempDir()
	report := enrolledReport(t)
	chipHex := hex.EncodeToString(report[chipIDAt : chipIDAt+64])
	return operatorFiles{
		dir:        dir,
		minTCB:     write(t, dir, "min-tcb.json", []byte(genoaMinTCB)),
		inventory:  write(t, dir, "chips.txt", []byte(chipHex+"\n")),
		enrollment: write(t, dir, "report.bin", report) + "=" + write(t, dir, "challenge.bin", report[reportDataAt:reportDataAt+64]),
	}
}

func (f operatorFiles) inputs() *collateralFlags {
	return &collateralFlags{amd: true, minTCBPath: f.minTCB, inventoryPath: f.inventory, enrollments: []string{f.enrollment}}
}

func (f operatorFiles) flags() []string {
	return []string{"--amd-collateral", "--min-tcb", f.minTCB, "--chips", f.inventory, "--enroll", f.enrollment}
}

func (f operatorFiles) reviewed(t *testing.T) reviewedSNPInputs {
	t.Helper()
	reviewed, err := f.inputs().read()
	if err != nil {
		t.Fatal(err)
	}
	return reviewed
}

// recordedKDS serves the fixture VCEK and the recorded Genoa CRL, and counts requests.
func recordedKDS(t *testing.T, requests *[]string) *http.Client {
	t.Helper()
	answers := map[string][]byte{
		"/vcek/v1/Genoa/crl": mustRead(t, genoaCRLFixture),
	}
	vcek := mustRead(t, vcek27Fixture)
	return &http.Client{
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			*requests = append(*requests, r.URL.String())
			body, ok := answers[r.URL.Path]
			if strings.HasSuffix(r.URL.RawQuery, "ucodeSPL=27") {
				body, ok = vcek, true
			}
			if !ok {
				return &http.Response{StatusCode: http.StatusNotFound, Status: "404 Not Found", Body: http.NoBody}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
		}),
	}
}

func prepareSNPOnCRLDay(t *testing.T, reviewed reviewedSNPInputs, out string, w io.Writer) error {
	t.Helper()
	var requests []string
	connected := snpPreparation{
		amd: recordedKDS(t, &requests),
		now: func() time.Time { return crlDay },
	}
	return connected.run(t.Context(), reviewed, out, w)
}

func TestPrepareSNPAndCheckSNPPrintTheReviewedGeneration(t *testing.T) {
	files := newOperatorFiles(t)
	out := filepath.Join(files.dir, "generation.json")
	var prepared, checked bytes.Buffer
	if err := prepareSNPOnCRLDay(t, files.reviewed(t), out, &prepared); err != nil {
		t.Fatal(err)
	}
	file := mustRead(t, out)
	digest := sha256.Sum256(file)
	report := enrolledReport(t)
	want := fmt.Sprintf("enrolled Genoa chip %x at TCB 10.0.27.27\nminimum TCB Genoa 10.0.27.27\ngeneration %x prepared at 2026-10-15T00:00:01Z\n",
		report[chipIDAt:chipIDAt+64], digest)
	if prepared.String() != want {
		t.Fatalf("prepare printed %q, want %q", prepared.String(), want)
	}
	cmd := checkGeneration()
	cmd.SetArgs(append(files.flags(), out))
	cmd.SetOut(&checked)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if checked.String() != prepared.String() {
		t.Fatalf("check printed %q, prepare printed %q", checked.String(), prepared.String())
	}
}

func TestPrepareSNPFetchesOnlyBeforeItStamps(t *testing.T) {
	files := newOperatorFiles(t)
	var requests []string
	clockReads := 0
	connected := snpPreparation{
		amd: recordedKDS(t, &requests),
		now: func() time.Time {
			clockReads++
			return crlDay
		},
	}
	if err := connected.run(t.Context(), files.reviewed(t), filepath.Join(files.dir, "generation.json"), io.Discard); err != nil {
		t.Fatal(err)
	}
	if clockReads != 1 || len(requests) != 2 {
		t.Fatalf("read the clock %d times and fetched %v, want one stamp after one VCEK and one CRL", clockReads, requests)
	}
	file, err := generation.ReadFile(filepath.Join(files.dir, "generation.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(requests[0], "teeSPL=0&") || !strings.Contains(string(file), `\u0026teeSPL=00\u0026`) {
		t.Fatalf("fetched %s; the generation must hold its VCEK under the two-digit spelling", requests[0])
	}
}

func TestPrepareSNPWritesNothingUnlessTheGenerationEnrollsTheReview(t *testing.T) {
	report := enrolledReport(t)
	for name, change := range map[string]func(t *testing.T, f *operatorFiles){
		"a chip outside the inventory": func(t *testing.T, f *operatorFiles) {
			f.inventory = write(t, f.dir, "chips.txt", []byte(strings.Repeat("0c", 64)+"\n"))
		},
		"an inventory chip without a report": func(t *testing.T, f *operatorFiles) {
			f.inventory = write(t, f.dir, "chips.txt", []byte(hex.EncodeToString(report[chipIDAt:chipIDAt+64])+"\n"+strings.Repeat("0c", 64)+"\n"))
		},
		"another challenge": func(t *testing.T, f *operatorFiles) {
			reportPath, _, _ := strings.Cut(f.enrollment, "=")
			f.enrollment = reportPath + "=" + write(t, f.dir, "challenge.bin", make([]byte, 64))
		},
		"a minimum TCB above the report": func(t *testing.T, f *operatorFiles) {
			f.minTCB = write(t, f.dir, "min-tcb.json", []byte(`{"Genoa":{"bootloader":10,"tee":0,"snp":27,"microcode":28}}`))
		},
		"a minimum TCB of a family without a report": func(t *testing.T, f *operatorFiles) {
			f.minTCB = write(t, f.dir, "min-tcb.json", []byte(`{"Genoa":{"bootloader":10,"tee":0,"snp":27,"microcode":27},"Milan":{"bootloader":1,"tee":0,"snp":0,"microcode":0}}`))
		},
		"no minimum TCB of the report's family": func(t *testing.T, f *operatorFiles) {
			f.minTCB = write(t, f.dir, "min-tcb.json", []byte(`{}`))
		},
	} {
		files := newOperatorFiles(t)
		change(t, &files)
		out := filepath.Join(files.dir, "generation.json")
		reviewed, err := files.inputs().read()
		if err == nil {
			err = prepareSNPOnCRLDay(t, reviewed, out, io.Discard)
		}
		if err == nil {
			t.Errorf("prepared a generation with %s", name)
		}
		if _, statErr := os.Stat(out); !errors.Is(statErr, fs.ErrNotExist) {
			t.Errorf("wrote a generation with %s", name)
		}
	}
}

func TestPrepareSNPWritesNothingStampedOutsideTheCRLWindow(t *testing.T) {
	files := newOperatorFiles(t)
	out := filepath.Join(files.dir, "generation.json")
	var requests []string
	connected := snpPreparation{
		amd: recordedKDS(t, &requests),
		now: func() time.Time { return time.Date(2026, 11, 9, 1, 0, 0, 0, time.UTC) },
	}
	if err := connected.run(t.Context(), files.reviewed(t), out, io.Discard); err == nil {
		t.Fatal("prepared a generation stamped after its CRL's nextUpdate")
	}
}

func TestCheckSNPRefuses(t *testing.T) {
	prepared := newOperatorFiles(t)
	out := filepath.Join(prepared.dir, "generation.json")
	if err := prepareSNPOnCRLDay(t, prepared.reviewed(t), out, io.Discard); err != nil {
		t.Fatal(err)
	}
	file := mustRead(t, out)
	for name, tc := range map[string]struct {
		file   []byte
		change func(t *testing.T, f *operatorFiles)
	}{
		"other minimum TCBs": {file: file, change: func(t *testing.T, f *operatorFiles) {
			f.minTCB = write(t, f.dir, "min-tcb.json", []byte(`{"Genoa":{"bootloader":10,"tee":0,"snp":26,"microcode":27}}`))
		}},
		"another inventory": {file: file, change: func(t *testing.T, f *operatorFiles) {
			f.inventory = write(t, f.dir, "chips.txt", []byte(strings.Repeat("0c", 64)+"\n"))
		}},
		"a preparation time after the CRL's nextUpdate": {file: bytes.Replace(file, []byte(`"prepared_at":"2026-10-15T00:00:01Z"`), []byte(`"prepared_at":"2026-11-15T00:00:01Z"`), 1), change: func(*testing.T, *operatorFiles) {}},
		"a changed VCEK byte":                           {file: changedVCEKByte(t, file), change: func(*testing.T, *operatorFiles) {}},
	} {
		files := newOperatorFiles(t)
		tc.change(t, &files)
		generationPath := write(t, files.dir, "generation.json", tc.file)
		cmd := checkGeneration()
		cmd.SetArgs(append(files.flags(), generationPath))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		if err := cmd.Execute(); err == nil {
			t.Errorf("checked a generation against %s", name)
		}
	}
}

func TestReadInventoryRefuses(t *testing.T) {
	dir := t.TempDir()
	chip := strings.Repeat("ab", 64)
	for name, text := range map[string]string{
		"no chip":         "\n",
		"an uppercase ID": strings.ToUpper(chip) + "\n",
		"a short ID":      chip[2:] + "\n",
		"a chip twice":    chip + "\n" + chip + "\n",
		"a line not hex":  chip + "\nnot a chip\n",
	} {
		if _, err := readInventory(write(t, dir, "chips.txt", []byte(text))); err == nil {
			t.Errorf("read an inventory with %s", name)
		}
	}
}

// changedVCEKByte flips a byte inside the signature of the generation's VCEK.
func changedVCEKByte(t *testing.T, file []byte) []byte {
	t.Helper()
	var g generation.Generation
	if err := json.Unmarshal(file, &g); err != nil {
		t.Fatal(err)
	}
	for i := range g.Objects {
		if strings.Contains(g.Objects[i].URL, "SPL=") {
			g.Objects[i].Body[len(g.Objects[i].Body)-1] ^= 1
		}
	}
	changed, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return changed
}

func TestPrepareAndCheckTakeAMDInputsOnlyWithTheAMDFlag(t *testing.T) {
	files := newOperatorFiles(t)
	out := filepath.Join(files.dir, "generation.json")
	quote := filepath.Join(files.dir, "quote.bin")
	for name, args := range map[string][]string{
		"AMD inputs without --amd-collateral": {"--min-tcb", files.minTCB, "--chips", files.inventory, "--enroll", files.enrollment, quote, out},
		"--min-tcb alone with a quote":        {"--min-tcb", files.minTCB, quote, out},
		"--amd-collateral without --chips":    {"--amd-collateral", "--min-tcb", files.minTCB, "--enroll", files.enrollment, out},
		"--amd-collateral with a quote":       append(files.flags(), quote, out),
		"a quote without a generation file":   {quote},
	} {
		for _, command := range []func() *cobra.Command{prepareGeneration, checkGeneration} {
			cmd := command()
			cmd.SetArgs(args)
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			if err := cmd.Execute(); err == nil {
				t.Errorf("%s ran with %s", cmd.Name(), name)
			}
		}
		if _, err := os.Stat(out); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("wrote a generation with %s", name)
		}
	}
}
