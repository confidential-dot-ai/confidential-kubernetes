// Package release parses c8s.release-manifest/v1 documents, which tie the boot
// manifests, root disks and component set of one C8s release to its source commit.
package release

import (
	"errors"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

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
	var m ReleaseManifest
	if err := jcs.UnmarshalExact(raw, maxReleaseManifestBytes, &m); err != nil {
		return ReleaseManifest{}, err
	}
	if err := m.validate(); err != nil {
		return ReleaseManifest{}, err
	}
	return m, nil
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
