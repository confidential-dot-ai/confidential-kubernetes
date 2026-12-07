package nriimagepolicy

import (
	"strings"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// mountStorageInspector proves a storage property from the mounted source.
// Implementations return Unknown whenever the complete proof is unavailable.
type mountStorageInspector interface {
	Inspect(source string) allowlist.MountStorage
}

// mountOriginInspector names what backs a path. Implementations answer
// nothing for a path they cannot read.
type mountOriginInspector interface {
	// Origin is the origin of path, which must not itself be a symlink.
	Origin(path string) (mountOrigin, bool)
	// VolumeOrigins are the origins of the directories under a pod's volumes
	// directory that a subPath of the pod volume named volume can come from.
	VolumeOrigins(volumes, volume string) []mountOrigin
}

// mountOrigin is where a path's bytes live: the device of the mount holding
// it, as major:minor, and the clean path inside that device's filesystem.
type mountOrigin struct {
	device string
	root   string
}

// within reports whether o lies at or below parent on the same device.
func (o mountOrigin) within(parent mountOrigin) bool {
	if o.device == "" || o.device != parent.device {
		return false
	}
	return parent.root == "/" || o.root == parent.root || strings.HasPrefix(o.root, parent.root+"/")
}
