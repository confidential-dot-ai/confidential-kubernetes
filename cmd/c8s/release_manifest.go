//go:build !c8s_node

package main

import "github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/releasemanifest"

func init() {
	rootCmd.AddCommand(releasemanifest.NewCmd())
}
