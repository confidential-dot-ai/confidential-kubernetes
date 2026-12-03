package collateral

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
)

func prepareGeneration() *cobra.Command {
	var flags collateralFlags
	cmd := &cobra.Command{
		Use:   "prepare (RAW-QUOTE | --amd-collateral --min-tcb FILE --chips FILE --enroll REPORT=CHALLENGE...) NEW-FILE",
		Short: "Write the generation an offline cluster verifies TDX quotes or SEV-SNP reports with",
		Long: `On a connected workstation with a synchronized clock, fetch the vendor objects
that verify the enrolled evidence and stamp them with the time read after the
last fetch. The generation is written only if it verifies the evidence by
itself at that time. Prints the file's SHA-256.

Without --amd-collateral, fetch the Intel objects that verify the enrolled TDX
quote and require an UpToDate verdict.

With --amd-collateral, fetch from AMD the VCEK for each enrolled report's chip
and reported TCB and the VCEK CRL of each family. The generation must also
verify every report against its challenge and the minimum TCBs, and enroll
exactly the inventory's chips. Also prints the enrolled chips and the minimum
TCBs.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			enrolled, out, err := flags.evidence(args)
			if err != nil {
				return err
			}
			client := vendorClient()
			defer client.CloseIdleConnections()
			return enrolled.prepare(cmd.Context(), vendorConnection{client: client, now: time.Now}, out, cmd.OutOrStdout())
		},
	}
	flags.bind(cmd)
	return cmd
}

func checkGeneration() *cobra.Command {
	var flags collateralFlags
	cmd := &cobra.Command{
		Use:   "check (RAW-QUOTE | --amd-collateral --min-tcb FILE --chips FILE --enroll REPORT=CHALLENGE...) GENERATION",
		Short: "Verify enrolled TDX or SEV-SNP evidence against a generation, without network",
		Long: `Verify the enrolled evidence from the generation's objects alone, judged at its
preparation time. Prints the file's SHA-256.

Without --amd-collateral, require an UpToDate verdict on the enrolled TDX quote.

With --amd-collateral, require the generation's AMD objects to be valid, its
minimum TCBs to equal --min-tcb, its chips to be exactly the inventory's, and
each of its VCEKs to verify an enrolled report against its challenge. Also
prints the enrolled chips and the minimum TCBs.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			enrolled, generationPath, err := flags.evidence(args)
			if err != nil {
				return err
			}
			return enrolled.check(cmd.Context(), generationPath, cmd.OutOrStdout())
		},
	}
	flags.bind(cmd)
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
}

func (q tdxQuote) prepare(ctx context.Context, vendor vendorConnection, out string, w io.Writer) error {
	connected := preparation{
		intel: vendor.client,
		now:   vendor.now,
	}
	return connected.run(ctx, q.path, out, w)
}

func (q tdxQuote) check(ctx context.Context, generationPath string, w io.Writer) error {
	return checkEnrolledQuote(ctx, q.path, generationPath, w)
}

type preparation struct {
	intel *http.Client
	now   func() time.Time
}

func (p preparation) run(ctx context.Context, quotePath, out string, w io.Writer) error {
	quote, err := os.ReadFile(quotePath)
	if err != nil {
		return err
	}
	objects, err := p.fetchIntelObjects(ctx, quote)
	if err != nil {
		return err
	}
	fetched := generation.Generation{
		PreparedAt: nextWholeSecond(p.now),
		Objects:    objects,
	}
	file, err := fetched.Encode()
	if err != nil {
		return err
	}
	// INVARIANT: a generation is written only if its file verifies the enrolled quote without network.
	written, err := generation.Parse(file)
	if err != nil {
		return err
	}
	if err := verifyEnrolledQuote(ctx, quote, written); err != nil {
		return fmt.Errorf("the fetched objects do not verify the enrolled quote by themselves: %w", err)
	}
	if err := fileutil.WriteNew(out, file, 0o644); err != nil {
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

func checkEnrolledQuote(ctx context.Context, quotePath, generationPath string, w io.Writer) error {
	quote, err := os.ReadFile(quotePath)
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
