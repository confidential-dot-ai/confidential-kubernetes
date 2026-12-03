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
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
)

func prepareGeneration() *cobra.Command {
	return &cobra.Command{
		Use:   "prepare RAW-QUOTE NEW-FILE",
		Short: "Write the generation an offline cluster verifies TDX quotes with",
		Long: `On a connected workstation with a synchronized clock, fetch the Intel objects
that verify the enrolled TDX quote, require an UpToDate verdict, and stamp them
with the time read after the last fetch. The generation is written only if it
verifies the quote by itself at that time. Prints the file's SHA-256.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := intelClient()
			defer client.CloseIdleConnections()
			connected := preparation{
				intel: client,
				now:   time.Now,
			}
			return connected.run(cmd.Context(), args[0], args[1], cmd.OutOrStdout())
		},
	}
}

func checkGeneration() *cobra.Command {
	return &cobra.Command{
		Use:   "check RAW-QUOTE GENERATION",
		Short: "Verify an enrolled TDX quote against a generation, without network",
		Long: `Require an UpToDate verdict on the enrolled TDX quote from the generation's
objects alone, judged at its preparation time. Prints the file's SHA-256.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return checkEnrolledQuote(cmd.Context(), args[0], args[1], cmd.OutOrStdout())
		},
	}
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
		PreparedAt: p.nextWholeSecond(),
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
func (p preparation) nextWholeSecond() time.Time {
	return p.now().UTC().Truncate(time.Second).Add(time.Second)
}

func checkEnrolledQuote(ctx context.Context, quotePath, generationPath string, w io.Writer) error {
	quote, err := os.ReadFile(quotePath)
	if err != nil {
		return err
	}
	file, err := readGenerationFile(generationPath)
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

func readGenerationFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	file, err := readutil.ReadAll(f, generation.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return file, nil
}

func verifyEnrolledQuote(ctx context.Context, quote []byte, alone *generation.Generation) error {
	return localverify.VerifyEnrolledTDXQuote(ctx, quote, alone, alone.PreparedAt)
}

func report(w io.Writer, file []byte, preparedAt time.Time) error {
	digest := sha256.Sum256(file)
	_, err := fmt.Fprintf(w, "generation %s prepared at %s\n", hex.EncodeToString(digest[:]), preparedAt.UTC().Format(time.RFC3339))
	return err
}
