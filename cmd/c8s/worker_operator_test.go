//go:build !c8s_node && linux

package main

import (
	"slices"
	"testing"
)

// The images bake this build, so it offers a worker's boot commands too.
func TestOperatorBuildOffersEveryWorkerCommand(t *testing.T) {
	if got := workerSubcommands(t); !slices.Equal(got, []string{"control-plane", "floor", "new", "pod-floor", "stage", "stage-generation"}) {
		t.Fatalf("worker commands = %v, want control-plane, floor, new, pod-floor, stage and stage-generation", got)
	}
}
