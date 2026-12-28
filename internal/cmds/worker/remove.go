//go:build !c8s_node

package worker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// Removal is a node image set without a worker image. Nodes is the set in
// force without every entry that certifies the image, whatever launch the
// entry binds.
type Removal struct {
	Nodes   []byte
	removed []string
	kept    []string
}

// Empty says that no entry of the set in force certifies the image, so there
// is nothing to sign.
func (r Removal) Empty() bool { return len(r.removed) == 0 }

// Remove takes a worker image, as 'c8s measurements derive' writes its
// measurements, out of the node image set in force.
func Remove(workerImage, nodesInForce []byte) (Removal, error) {
	image, err := parseWorkerImage(workerImage)
	if err != nil {
		return Removal{}, err
	}
	nodes, err := parseSetInForce(nodesInForce, image.Family)
	if err != nil {
		return Removal{}, err
	}
	var r Removal
	kept := refvalues.ReferenceValues{Family: nodes.Family}
	for _, pin := range nodes.Images {
		certified := false
		for _, guest := range image.Images {
			same, err := certifies(pin, guest)
			if err != nil {
				return Removal{}, err
			}
			certified = certified || same
		}
		if certified {
			r.removed = append(r.removed, pin.Name)
			continue
		}
		r.kept = append(r.kept, pin.Name)
		kept.Images = append(kept.Images, pin)
	}
	if r.Empty() {
		return r, nil
	}
	if len(kept.Images) == 0 {
		return Removal{}, errors.New("--worker-image is the only node image certified, and the set must name one: accept the workers that replace it first")
	}
	if r.Nodes, err = refvalues.Format(kept); err != nil {
		return Removal{}, fmt.Errorf("the node images without the worker image: %w", err)
	}
	return r, cdschain.CheckNodes(r.Nodes)
}

// certifies reports whether pin admits a guest of image, its launch binding
// aside. TDX images can share the launch digest and differ in registers alone,
// so an image that leaves out a register pin names is refused, not guessed at.
func certifies(pin, image remote.ImagePin) (bool, error) {
	if !bytes.Equal(pin.Digest, image.Digest) {
		return false, nil
	}
	same := true
	for index, value := range pin.Registers {
		measured, ok := image.Registers[index]
		if !ok {
			return false, fmt.Errorf("--worker-image entry %q has no RTMR[%d], which the certified node image %q pins: pass the image's measurements as 'c8s measurements derive' writes them", image.Name, index, pin.Name)
		}
		same = same && bytes.Equal(value, measured)
	}
	return same, nil
}

// Report prints the entries signing removes and the ones it leaves.
func (r Removal) Report(w io.Writer) error {
	var b strings.Builder
	b.WriteString("Signing stops certifying these node images:\n")
	for _, name := range r.removed {
		fmt.Fprintf(&b, "  %s\n", name)
	}
	b.WriteString("It still certifies:\n")
	for _, name := range r.kept {
		fmt.Fprintf(&b, "  %s\n", name)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
