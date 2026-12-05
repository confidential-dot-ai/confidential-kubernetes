package published

import (
	"fmt"
	"maps"
	"slices"

	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// Release is what one or more signed releases let a chain hold: the image
// digests a workload may run, the component sets an allowlist may admit, by
// version, and the node images the Trust Authority may certify. A client
// holds every nodes and policy entry of the chain, and its seed, to it, so the
// operator key chooses among released code but cannot add code.
type Release struct {
	images     map[string]bool
	components map[string]string
	nodes      []remote.ImagePin
}

// NewRelease is the Release of one release: images are its image digests
// (sha256:<hex>), seed and componentSet its allowlist seed and component set,
// whose image digests it admits too, and nodes its node images.
func NewRelease(images []string, seed, componentSet []byte, nodes refvalues.ReferenceValues) (Release, error) {
	r := Release{images: map[string]bool{}, components: map[string]string{}, nodes: nodes.Images}
	for _, d := range images {
		r.images[d] = true
	}
	for _, doc := range [][]byte{seed, componentSet} {
		al, err := allowlist.ParseJSON(doc)
		if err != nil {
			return Release{}, err
		}
		for _, w := range al.Workloads {
			r.addDigests(w)
		}
		for version, set := range al.Components {
			for _, w := range set.Entries {
				r.addDigests(w)
			}
			r.components[version] = set.DigestString()
		}
	}
	return r, nil
}

// AddImages admits more image digests (sha256:<hex>), such as those of a
// signed application release.
func (r *Release) AddImages(digests ...string) {
	r.Merge(Release{})
	for _, d := range digests {
		r.images[d] = true
	}
}

// Merge admits what o admits too, as when a cluster moves between releases.
func (r *Release) Merge(o Release) {
	if r.images == nil {
		*r = Release{images: map[string]bool{}, components: map[string]string{}}
	}
	maps.Copy(r.images, o.images)
	maps.Copy(r.components, o.components)
	r.nodes = append(r.nodes, o.nodes...)
}

func (r *Release) addDigests(w allowlist.Workload) {
	for _, d := range w.Digests() {
		r.images[d.String()] = true
	}
}

// CheckAllowlist requires every image of doc's workloads to be a released
// one and every component set to be its release's. What else a workload
// entry allows (command, arguments, environment, mounts, grants, egress) is
// the operator's choice.
func (r Release) CheckAllowlist(doc []byte) error {
	al, err := allowlist.ParseJSON(doc)
	if err != nil {
		return err
	}
	for name, w := range al.Workloads {
		for _, d := range w.Digests() {
			if !r.images[d.String()] {
				return fmt.Errorf("workload %q runs image %s, which no release you trust lists", name, d)
			}
		}
	}
	for version, set := range al.Components {
		if want, ok := r.components[version]; !ok || set.DigestString() != want {
			return fmt.Errorf("component set %s is not the one a release you trust publishes", version)
		}
	}
	return nil
}

// CheckNodes requires every image of a nodes entry to be a released node
// image. The launch each binds is the operator's choice.
func (r Release) CheckNodes(nodes string) error {
	set, err := refvalues.Parse([]byte(nodes))
	if err != nil {
		return err
	}
	for _, image := range set.Images {
		if !slices.ContainsFunc(r.nodes, func(n remote.ImagePin) bool { return sameImage(n, image) }) {
			return fmt.Errorf("node image %q is not a node image of a release you trust", image.Name)
		}
	}
	return nil
}
