//go:build !c8s_simtee

package sessionlauncher

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

// A launcher that was not built for it has no option that speaks of a
// simulation.
func TestThisBuildOffersNoSimulation(t *testing.T) {
	newRunCmd().Flags().VisitAll(func(f *pflag.Flag) {
		if strings.Contains(f.Name, "simulat") || strings.Contains(strings.ToLower(f.Usage), "simulat") {
			t.Errorf("--%s: a launcher of this build speaks of a simulation", f.Name)
		}
	})
}
