package main

import "github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/sessioncli"

func init() {
	rootCmd.AddCommand(sessioncli.NewCmd())
}
