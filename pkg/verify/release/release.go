// Package release parses the published documents a verifier checks a C8s cluster against:
// the boot manifest of each node image, the release manifest that ties them to root disks and
// a component set, the allowlist manifest of a product channel, and an operator's identity document.
package release

import "errors"

// ReleaseManifestSchema is the schema member of every release manifest.
const ReleaseManifestSchema = "c8s.release-manifest/v1"

const maxReleaseManifestBytes = 16 << 10

// ReleaseManifest holds only strings and value structs, so jcs.UnmarshalExact refuses a null or absent member.
type ReleaseManifest struct {
	Schema       string      `json:"schema"`
	Version      string      `json:"version"`
	Source       Source      `json:"source"`
	BootRefs     BootRefs    `json:"boot_refs"`
	RootFS       RootFS      `json:"rootfs"`
	ComponentSet ManifestRef `json:"component_set"`
}

// BootRefs names the boot manifest of each node role.
type BootRefs struct {
	TA     ManifestRef `json:"ta"`
	Worker ManifestRef `json:"worker"`
}

// RootFS holds the root disk of each node role.
type RootFS struct {
	TA     RoleRootFS `json:"ta"`
	Worker RoleRootFS `json:"worker"`
}

// RoleRootFS holds the tagged dm-verity root hash of one role's root disk.
type RoleRootFS struct {
	VerityRoothash string `json:"verity_roothash"`
}

// ParseReleaseManifest decodes at most 16 KiB of exact canonical bytes and refuses any value the schema does not allow.
func ParseReleaseManifest(raw []byte) (ReleaseManifest, error) {
	return decodeExact[ReleaseManifest](raw, maxReleaseManifestBytes)
}

func (m ReleaseManifest) validate() error {
	return errors.Join(
		require(m.Schema == ReleaseManifestSchema, "schema must be "+ReleaseManifestSchema),
		require(semanticVersion.MatchString(m.Version), "version must be a semantic version"),
		m.Source.validate(),
		m.BootRefs.TA.validate("boot_refs.ta"),
		m.BootRefs.Worker.validate("boot_refs.worker"),
		require(taggedSHA256.MatchString(m.RootFS.TA.VerityRoothash), "rootfs.ta.verity_roothash must be a tagged SHA-256"),
		require(taggedSHA256.MatchString(m.RootFS.Worker.VerityRoothash), "rootfs.worker.verity_roothash must be a tagged SHA-256"),
		m.ComponentSet.validate("component_set"),
	)
}
