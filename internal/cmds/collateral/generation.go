package collateral

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
)

const maxQuoteBytes = 1 << 20

type gpuFlags struct {
	evidencePath string
	evidenceSet  bool
	toolPath     string
	toolSet      bool
}

func (f *gpuFlags) bind(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.evidencePath, "gpu-evidence", "", "with TDX, enrolled /attest JSON response carrying TDX and NVIDIA GPU evidence")
	cmd.Flags().StringVar(&f.toolPath, "gpu-tool", "", "with --gpu-evidence, path to attestation-site-collateral (default $C8S_GPU_TOOL or PATH)")
}

func (f *gpuFlags) markChanged(cmd *cobra.Command) {
	f.evidenceSet = cmd.Flags().Changed("gpu-evidence")
	f.toolSet = cmd.Flags().Changed("gpu-tool")
}

func (f gpuFlags) anySet() bool {
	return f.evidenceSet || f.toolSet || f.evidencePath != "" || f.toolPath != ""
}

func attachGPUFlags(enrolled enrolledEvidence, amd bool, gpu gpuFlags) (enrolledEvidence, error) {
	if amd {
		if gpu.anySet() {
			return nil, errors.New("--gpu-evidence and --gpu-tool are not supported with --amd-collateral")
		}
		return enrolled, nil
	}
	if q, ok := enrolled.(tdxQuote); ok {
		q.gpu = gpu
		return q, nil
	}
	return enrolled, nil
}

func loadEnrolledInputs(quotePath string, gpu gpuFlags) (quote []byte, enrolled EnrolledGPUEvidence, tool GPUTool, withGPU bool, err error) {
	if gpu.evidenceSet && strings.TrimSpace(gpu.evidencePath) == "" {
		return nil, enrolled, tool, false, errors.New("--gpu-evidence must not be empty")
	}
	if gpu.toolSet && strings.TrimSpace(gpu.toolPath) == "" {
		return nil, enrolled, tool, false, errors.New("--gpu-tool must not be empty")
	}
	if gpu.evidencePath == "" {
		if gpu.toolPath != "" {
			return nil, enrolled, tool, false, errors.New("--gpu-tool requires --gpu-evidence")
		}
	} else {
		withGPU = true
	}
	quote, err = ReadRegularFile(quotePath, maxQuoteBytes)
	if err != nil || !withGPU {
		return quote, enrolled, tool, withGPU, err
	}
	enrolled, err = ReadEnrolledGPUEvidence(gpu.evidencePath, quote)
	if err != nil {
		return nil, enrolled, tool, false, err
	}
	tool, err = ResolveGPUTool(gpu.toolPath)
	if err != nil {
		return nil, enrolled, tool, false, err
	}
	return quote, enrolled, tool, true, nil
}

func prepareGeneration() *cobra.Command {
	var (
		flags collateralFlags
		gpu   gpuFlags
	)
	cmd := &cobra.Command{
		Use:   "prepare (RAW-QUOTE | --amd-collateral --min-tcb FILE --chips FILE --enroll REPORT=CHALLENGE...) NEW-FILE",
		Short: "Write the generation an offline cluster verifies TDX quotes or SEV-SNP reports with",
		Long: `On a connected workstation with a synchronized clock, fetch the vendor objects
that verify the enrolled evidence and stamp them with the time read after the
last fetch. The generation is written only if it verifies the evidence by
itself at that time. Prints the file's SHA-256.

Without --amd-collateral, fetch the Intel objects that verify the enrolled TDX
quote and require an UpToDate verdict. With --gpu-evidence, also record the
NVIDIA RIMs and certificate statuses the SDK asks for, verify the encoded
generation offline before writing it, and print each enrolled GPU's UEID.

With --amd-collateral, fetch from AMD the VCEK for each enrolled report's chip
and reported TCB and the VCEK CRL of each family. The generation must also
verify every report against its challenge and the minimum TCBs, and enroll
exactly the inventory's chips. Also prints the enrolled chips and the minimum
TCBs.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			gpu.markChanged(cmd)
			enrolled, out, err := flags.evidence(args)
			if err != nil {
				return err
			}
			enrolled, err = attachGPUFlags(enrolled, flags.amd, gpu)
			if err != nil {
				return err
			}
			client := vendorClient()
			defer client.CloseIdleConnections()
			return enrolled.prepare(cmd.Context(), vendorConnection{client: client, now: time.Now}, out, cmd.OutOrStdout())
		},
	}
	flags.bind(cmd)
	gpu.bind(cmd)
	return cmd
}

func checkGeneration() *cobra.Command {
	var (
		flags collateralFlags
		gpu   gpuFlags
	)
	cmd := &cobra.Command{
		Use:   "check (RAW-QUOTE | --amd-collateral --min-tcb FILE --chips FILE --enroll REPORT=CHALLENGE...) GENERATION",
		Short: "Verify enrolled TDX or SEV-SNP evidence against a generation, without network",
		Long: `Verify the enrolled evidence from the generation's objects alone, judged at its
preparation time. Prints the file's SHA-256.

Without --amd-collateral, require an UpToDate verdict on the enrolled TDX quote.
With --gpu-evidence, also verify the generation and enrolled GPU evidence
offline with attestation-site-collateral and print each enrolled GPU's UEID.

With --amd-collateral, require the generation's AMD objects to be valid, its
minimum TCBs to equal --min-tcb, its chips to be exactly the inventory's, and
each of its VCEKs to verify an enrolled report against its challenge. Also
prints the enrolled chips and the minimum TCBs.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			gpu.markChanged(cmd)
			enrolled, generationPath, err := flags.evidence(args)
			if err != nil {
				return err
			}
			enrolled, err = attachGPUFlags(enrolled, flags.amd, gpu)
			if err != nil {
				return err
			}
			return enrolled.check(cmd.Context(), generationPath, cmd.OutOrStdout())
		},
	}
	flags.bind(cmd)
	gpu.bind(cmd)
	return cmd
}

// enrolledEvidence is what a generation must verify by itself: a TDX quote,
// or reviewed SEV-SNP reports.
type enrolledEvidence interface {
	prepare(ctx context.Context, vendor vendorConnection, out string, w io.Writer) error
	check(ctx context.Context, generationPath string, w io.Writer) error
}

// vendorConnection is how a preparation reaches its vendor and reads the time.
type vendorConnection struct {
	client *http.Client
	now    func() time.Time
}

// tdxQuote is an enrolled raw TDX quote.
type tdxQuote struct {
	path string
	gpu  gpuFlags
}

func (q tdxQuote) prepare(ctx context.Context, vendor vendorConnection, out string, w io.Writer) error {
	connected := preparation{
		intel: vendor.client,
		now:   vendor.now,
		gpu:   q.gpu,
	}
	return connected.run(ctx, q.path, out, w)
}

func (q tdxQuote) check(ctx context.Context, generationPath string, w io.Writer) error {
	return checkEnrolledQuoteWithGPU(ctx, q.path, generationPath, q.gpu, w)
}

type preparation struct {
	intel *http.Client
	now   func() time.Time
	gpu   gpuFlags
}

func (p preparation) run(ctx context.Context, quotePath, out string, w io.Writer) error {
	quote, enrolled, tool, withGPU, err := loadEnrolledInputs(quotePath, p.gpu)
	if err != nil {
		return err
	}
	objects, err := p.fetchIntelObjects(ctx, quote)
	if err != nil {
		return err
	}
	var recordedUEIDs []string
	if withGPU {
		var nvidiaObjects []generation.Object
		nvidiaObjects, recordedUEIDs, err = tool.Record(ctx, enrolled)
		if err != nil {
			return err
		}
		objects = append(objects, nvidiaObjects...)
		slices.SortFunc(objects, func(a, b generation.Object) int {
			return strings.Compare(a.URL, b.URL)
		})
	}
	fetched := generation.Generation{
		PreparedAt: nextWholeSecond(p.now),
		Objects:    objects,
	}
	file, err := fetched.Encode()
	if err != nil {
		return err
	}
	// INVARIANT: a generation is written only if its file verifies the enrolled evidence without network.
	written, err := generation.Parse(file)
	if err != nil {
		return err
	}
	if err := verifyEnrolledQuote(ctx, quote, written); err != nil {
		return fmt.Errorf("the fetched objects do not verify the enrolled quote by themselves: %w", err)
	}
	if withGPU {
		checkedUEIDs, err := tool.Check(ctx, file, enrolled)
		if err != nil {
			return err
		}
		if !slices.Equal(recordedUEIDs, checkedUEIDs) {
			return errors.New("GPU UEIDs changed between record and offline check")
		}
	}
	if err := fileutil.WriteNew(out, file, 0o644); err != nil {
		return err
	}
	if err := ReportGPUs(w, recordedUEIDs); err != nil {
		return err
	}
	return report(w, file, written.PreparedAt)
}

// fetchIntelObjects returns the objects Intel serves for quote, sorted by
// URL. Every fetch is over when it returns.
func (p preparation) fetchIntelObjects(ctx context.Context, quote []byte) ([]generation.Object, error) {
	fetched := map[string]generation.Object{}
	fetch := &capture{
		ctx:    ctx,
		client: p.intel,
		record: func(address string, header http.Header, body []byte) error {
			object, err := generation.NewIntelObject(address, header, body)
			if err != nil {
				return err
			}
			fetched[address] = object
			return nil
		},
	}
	if err := localverify.VerifyEnrolledTDXQuote(ctx, quote, fetch, p.now()); err != nil {
		return nil, err
	}
	var objects []generation.Object
	for _, address := range slices.Sorted(maps.Keys(fetched)) {
		objects = append(objects, fetched[address])
	}
	return objects, nil
}

// nextWholeSecond is later than the clock's reading, so later than every fetch before it.
func nextWholeSecond(now func() time.Time) time.Time {
	return now().UTC().Truncate(time.Second).Add(time.Second)
}

func checkEnrolledQuoteWithGPU(ctx context.Context, quotePath, generationPath string, gpu gpuFlags, w io.Writer) error {
	quote, enrolled, tool, withGPU, err := loadEnrolledInputs(quotePath, gpu)
	if err != nil {
		return err
	}
	file, err := generation.ReadFile(generationPath)
	if err != nil {
		return err
	}
	carried, err := generation.Parse(file)
	if err != nil {
		return err
	}
	if err := verifyEnrolledQuote(ctx, quote, carried); err != nil {
		return err
	}
	var ueids []string
	if withGPU {
		ueids, err = tool.Check(ctx, file, enrolled)
		if err != nil {
			return err
		}
	}
	if err := ReportGPUs(w, ueids); err != nil {
		return err
	}
	return report(w, file, carried.PreparedAt)
}

func verifyEnrolledQuote(ctx context.Context, quote []byte, alone *generation.Generation) error {
	return localverify.VerifyEnrolledTDXQuote(ctx, quote, alone, alone.PreparedAt)
}

func report(w io.Writer, file []byte, preparedAt time.Time) error {
	digest := sha256.Sum256(file)
	_, err := fmt.Fprintf(w, "generation %s prepared at %s\n", hex.EncodeToString(digest[:]), preparedAt.UTC().Format(time.RFC3339))
	return err
}
