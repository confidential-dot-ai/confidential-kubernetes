package ta

import (
	"fmt"
	"log/slog"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// seedWorkloads seeds the measured configuration's workload entries into
// store; the version-stable merge is Store.SeedWorkloads.
//
// Seeding runs before the HTTP server serves, so the first GET /allowlist
// reflects the configuration. Any error fails closed: Trust Authority must not serve an
// empty or partial allowlist because its seed could not be applied.
func seedWorkloads(store *allowlist.Store, seed *pkgallowlist.Allowlist) error {
	if err := taconfig.CheckSeed(seed); err != nil {
		return err
	}
	added, retired, err := store.SeedWorkloads(seed.Workloads)
	if err != nil {
		return fmt.Errorf("seed allowlist workloads: %w", err)
	}

	slog.Info("allowlist seeded", "workloads_added", added, "workloads_retired", retired, "workloads_in_seed", len(seed.Workloads))
	return nil
}
