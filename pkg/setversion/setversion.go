// Package setversion defines the grammar of a component set's version, shared
// by the allowlist key and the leaf's component-set stamp (pkg/armtls).
package setversion

import (
	"fmt"

	"golang.org/x/mod/semver"
)

// Check requires version to be a release tag without its leading v, in
// canonical semver: MAJOR.MINOR.PATCH with an optional pre-release and no build
// metadata, so one release has one spelling.
func Check(version string) error {
	if !isCanonicalSemver("v" + version) {
		return fmt.Errorf("version %q is not MAJOR.MINOR.PATCH, optionally with a pre-release, and nothing else", version)
	}
	return nil
}

// semver.Canonical drops build metadata and completes a shortened MAJOR or
// MAJOR.MINOR, so only the one spelling of a release equals it.
func isCanonicalSemver(tag string) bool {
	return semver.IsValid(tag) && semver.Canonical(tag) == tag
}
