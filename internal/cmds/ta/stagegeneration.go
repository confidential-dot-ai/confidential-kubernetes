package ta

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/initdata"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/launchbinding"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
)

// newStageGenerationCmd returns `ta stage-generation`, run in a Trust
// Authority VM at boot, before its attestation-api starts.
func newStageGenerationCmd() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "stage-generation",
		Short: "Write the generation this VM's launch file carries for its attestation-api",
		Long: `Read the launch file this VM was launched with and write the generation it
carries to ` + launchbinding.VerifierGenerationFile + `, where the
attestation-api of an offline cluster's image loads it when it starts. A
connected cluster's launch file carries none, and nothing is written. The
file is written once in a boot: a second run fails.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(*cobra.Command, []string) error {
			return stageGeneration(configPath, launchbinding.VerifierGenerationFile)
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "path to the launch file this VM was launched with (REQUIRED)")
	cmdsutil.RequireFlags(cmd, "config")
	return cmd
}

func stageGeneration(configPath, generationPath string) error {
	launchFile, err := readLaunchFile(configPath)
	if err != nil {
		return fmt.Errorf("read --config: %w", err)
	}
	if err := launchbinding.StageVerifierGeneration(launchFile, generationPath); err != nil {
		return fmt.Errorf("--config %s: %w", configPath, err)
	}
	return nil
}

// readLaunchFile reads no more than a launch file may hold.
func readLaunchFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readutil.ReadAll(f, initdata.MaxSize)
}
