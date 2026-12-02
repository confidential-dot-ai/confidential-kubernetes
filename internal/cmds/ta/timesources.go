package ta

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/launchbinding"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/timeserver"
)

// newTimeSourcesCmd returns `ta time-sources`, run by the ta-guest image
// before chrony starts.
func newTimeSourcesCmd() *cobra.Command {
	var configPath, attestationAPIURL string
	cmd := &cobra.Command{
		Use:   "time-sources",
		Short: "Write the launch file's fallback NTP servers for chrony",
		Long: `Confirm through the loopback attestation API that --config is the launch file
this VM was launched with, then write its timeServers as a chrony fragment
under ` + timeserver.ChronyDir + `, or remove the fragment when it names none.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return writeTimeSources(cmd.Context(), "", configPath, attestationAPIURL)
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "the launch file this VM was launched with")
	cmd.Flags().StringVar(&attestationAPIURL, "attestation-api-url", "", "URL of this VM's own attestation-api; it must name a loopback address")
	cmdsutil.RequireFlags(cmd, "config", "attestation-api-url")
	return cmd
}

// writeTimeSources removes the fragment first, so a launch file that fails a
// check leaves chrony on the image's NTS servers alone.
func writeTimeSources(ctx context.Context, rootDir, configPath, attestationAPIURL string) error {
	if err := timeserver.WriteChrony(rootDir, nil); err != nil {
		return err
	}
	document, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read --config: %w", err)
	}
	if err := requireLoopbackAttestationAPI(attestationAPIURL); err != nil {
		return err
	}
	platform, err := launchbinding.VerifyMeasuredLaunchFile(ctx, attestationAPIURL, document)
	if err != nil {
		return fmt.Errorf("--config %s is not the document this VM was launched with: %w", configPath, err)
	}
	measured, err := taconfig.ParseForFamily(document, platform)
	if err != nil {
		return fmt.Errorf("--config %s: %w", configPath, err)
	}
	return timeserver.WriteChrony(rootDir, measured.TimeServers)
}
