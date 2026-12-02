//go:build c8s_node

package main

import (
	"slices"
	"testing"
)

// A worker drafts and admits no documents.
func TestNodeBuildOffersOnlyAWorkersBootCommands(t *testing.T) {
	if got := workerSubcommands(t); !slices.Equal(got, []string{"stage", "stage-generation"}) {
		t.Fatalf("worker commands = %v, want only stage and stage-generation", got)
	}
}
