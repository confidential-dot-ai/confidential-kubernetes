//go:build !c8s_node

package main

import "github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/attestationprobes"

func init() {
	rootCmd.AddCommand(attestationprobes.NewCmd())
}
