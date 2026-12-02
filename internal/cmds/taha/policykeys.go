package taha

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taconn"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

func newPolicyKeysCmd(o *options) *cobra.Command {
	var keysPath string
	cmd := &cobra.Command{
		Use:   "policy-keys",
		Short: "Replace the policy keys of a replica set with policy keys",
		Long: `Write a policy-keys entry: --keys replaces the policy keys in force, signed
with --policy-key, a key in force now. Every later policy entry is signed by a
key of the new set. Clients keep their pin: it names the genesis set, and they
follow the rotation through the log.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			keys, err := os.ReadFile(keysPath)
			if err != nil {
				return fmt.Errorf("--keys: %w", err)
			}
			parsed, err := cdschain.ParseKeys(keys)
			if err != nil {
				return fmt.Errorf("--keys: %w", err)
			}
			digest, err := cdschain.KeySetDigest(parsed)
			if err != nil {
				return err
			}
			w, err := o.writer(cmd.Context())
			if err != nil {
				return err
			}
			state, err := w.verified(cmd.Context())
			if err != nil {
				return err
			}
			head, err := w.append(cmd.Context(), state, cdschain.TypePolicyKeys, cdschain.PolicyKeys{Keys: string(keys)})
			if errors.Is(err, errHeadMoved) {
				return fmt.Errorf("%w: another write landed first; run the command again", err)
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "policy keys sha256:%x at head %d (%s)\n", digest, head.Seq, head.Hash)
			return nil
		},
	}
	taconn.BindPolicyKeyFlag(cmd.Flags(), &o.Options)
	cmd.Flags().StringVar(&keysPath, "keys", "", "PEM file of the new P-256 policy public keys")
	_ = cmd.MarkFlagRequired("keys")
	return cmd
}

func newPolicyPinCmd() *cobra.Command {
	var keysPath, cluster string
	cmd := &cobra.Command{
		Use:   "policy-pin",
		Short: "Print the policy pin of a cluster and its genesis policy keys",
		Long: `Print <cluster>:<digest>, the pin 'c8s verify --policy-pin' takes, for
--cluster and the genesis policy keys in --policy-keys. It reads only the
files: compare its output with the pin 'c8s ta ha genesis' printed.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			keys, err := os.ReadFile(keysPath)
			if err != nil {
				return fmt.Errorf("--policy-keys: %w", err)
			}
			pin, err := cdschain.NewPin(cluster, keys)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), pin)
			return err
		},
	}
	cmd.Flags().StringVar(&keysPath, "policy-keys", "", "PEM file of the genesis policy public keys")
	cmd.Flags().StringVar(&cluster, "cluster", "", "the cluster ID")
	_ = cmd.MarkFlagRequired("policy-keys")
	_ = cmd.MarkFlagRequired("cluster")
	return cmd
}
