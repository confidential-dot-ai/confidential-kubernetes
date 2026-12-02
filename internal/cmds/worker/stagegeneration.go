package worker

import (
	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/launchbinding"
)

// NewStageGenerationCmd returns `worker stage-generation`, run on a worker at
// boot, before its attestation-api starts.
func NewStageGenerationCmd() *cobra.Command {
	var document string
	cmd := &cobra.Command{
		Use:   "stage-generation",
		Short: "Write the generation this worker's document pins for its attestation-api",
		Long: `Read the worker document the initrd staged and write the generation its
Trust Authority pin carries to ` + launchbinding.VerifierGenerationFile + `,
where the attestation-api of an offline cluster's image loads it when it
starts. A connected cluster's pin carries none, and nothing is written. The
file is written once in a boot: a second run fails.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(*cobra.Command, []string) error {
			return stageGeneration(document, launchbinding.VerifierGenerationFile)
		},
	}
	cmd.Flags().StringVar(&document, "document", stagedLaunchFile, "the worker document: the measured launch file the initrd stages here")
	return cmd
}

func stageGeneration(documentPath, generationPath string) error {
	document, err := readDocument(documentPath)
	if err != nil {
		return err
	}
	launchFile, err := trustAuthorityLaunchFile(document)
	if err != nil {
		return err
	}
	return launchbinding.StageVerifierGeneration(launchFile, generationPath)
}

// trustAuthorityLaunchFile is the launch file the document's Trust Authority pin embeds.
func trustAuthorityLaunchFile(document []byte) ([]byte, error) {
	doc, err := Parse(document)
	if err != nil {
		return nil, err
	}
	trustAuthority, err := doc.TA.Parse()
	if err != nil {
		return nil, err
	}
	return trustAuthority.LaunchFile, nil
}
