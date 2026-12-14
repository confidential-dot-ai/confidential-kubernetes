//go:build c8s_simtee

package sessionlauncher

import "testing"

// A build made for the simulation offers it on the launcher's command.
func TestRunOffersTheSimulation(t *testing.T) {
	for _, name := range []string{"simulated-tee", "simulated-kernel-word"} {
		if newRunCmd().Flags().Lookup(name) == nil {
			t.Errorf("the run command has no --%s", name)
		}
	}
}
