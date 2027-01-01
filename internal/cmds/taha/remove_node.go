//go:build !c8s_node

package taha

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/worker"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

func init() { operatorCommands = append(operatorCommands, newRemoveNodeCmd) }

func newRemoveNodeCmd(o *options) *cobra.Command {
	var imagePath string
	cmd := &cobra.Command{
		Use:   "remove-node",
		Short: "Stop certifying the workers of a worker image",
		Long: `Write a nodes entry: the node images the chain certifies now, without every
entry that certifies --worker-image, whichever worker document it binds. Replace
the workers that run the image first: from this entry on, they and their pods
get no new certificate. The command prints what it removes and what stays, and
writes only once you confirm on standard input. If no entry certifies the image,
it says so and writes nothing. It refuses to remove the last node image.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			image, err := os.ReadFile(imagePath)
			if err != nil {
				return fmt.Errorf("--worker-image: %w", err)
			}
			w, err := o.writer(cmd.Context())
			if err != nil {
				return err
			}
			state, err := w.verified(cmd.Context())
			if err != nil {
				return err
			}
			nodes, err := nodesInForce(state)
			if err != nil {
				return err
			}
			r, err := worker.Remove(image, nodes)
			if err != nil {
				return err
			}
			if r.Empty() {
				fmt.Fprintf(cmd.OutOrStdout(), "not certified at head %d (%s): nothing written\n", state.Head.Seq, state.Head.Hash)
				return nil
			}
			if err := r.Report(cmd.ErrOrStderr()); err != nil {
				return err
			}
			if !cmdsutil.Confirm(cmd.Context(), cmd.InOrStdin(), cmd.ErrOrStderr(), "stop certifying every worker that runs this image?") {
				return errors.New("not confirmed: nothing written")
			}
			head, err := w.append(cmd.Context(), state, cdschain.TypeNodes, cdschain.Nodes{Nodes: string(r.Nodes)})
			if errors.Is(err, errHeadMoved) {
				return fmt.Errorf("%w: another write landed first; run the command again", err)
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "nodes entry at head %d (%s)\n", head.Seq, head.Hash)
			return nil
		},
	}
	cmd.Flags().StringVar(&imagePath, "worker-image", "", "the worker image's measurements, as 'c8s measurements derive' writes them")
	_ = cmd.MarkFlagRequired("worker-image")
	return cmd
}
