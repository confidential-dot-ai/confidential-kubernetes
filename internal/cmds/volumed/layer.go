package volumed

import (
	"context"
	"fmt"
	"os"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/volume"
)

// A layer is one device-mapper mapping of a volume's stack.
type layer interface {
	mapper() string
	// open maps the layer on lower, the volume's device or the layer below.
	open(ctx context.Context, ops DeviceOps, lower string, b volume.Blob, key []byte) error
	close(ctx context.Context, ops DeviceOps) error
	// mountVolume mounts the volume whose stack this layer tops at target.
	mountVolume(ctx context.Context, ops DeviceOps, target *os.File) error
}

// cryptMapping decrypts the volume's device with the volume's key. It is the
// top of a mutable volume's stack, mounted writable ext4.
type cryptMapping struct {
	name string
}

func (c cryptMapping) mapper() string {
	return c.name
}

func (c cryptMapping) open(ctx context.Context, ops DeviceOps, lower string, b volume.Blob, key []byte) error {
	if err := ops.CryptOpen(ctx, lower, c.name, key, !b.Mutable); err != nil {
		return fmt.Errorf("volumed: open dm-crypt: %w", err)
	}
	return nil
}

func (c cryptMapping) close(ctx context.Context, ops DeviceOps) error {
	return ops.CryptClose(ctx, c.name)
}

func (c cryptMapping) mountVolume(ctx context.Context, ops DeviceOps, target *os.File) error {
	return ops.MountRW(ctx, devPath(c.name), target, fsTypeExt4)
}

// verityMapping checks every read of an immutable volume against the blob's
// root hash. It is always the top of the stack, mounted read-only erofs.
type verityMapping struct {
	name string
}

func (v verityMapping) mapper() string {
	return v.name
}

func (v verityMapping) open(ctx context.Context, ops DeviceOps, lower string, b volume.Blob, _ []byte) error {
	if err := ops.VerityOpen(ctx, lower, v.name, *b.Verity); err != nil {
		return fmt.Errorf("volumed: open dm-verity: %w", err)
	}
	return nil
}

func (v verityMapping) close(ctx context.Context, ops DeviceOps) error {
	return ops.VerityClose(ctx, v.name)
}

func (v verityMapping) mountVolume(ctx context.Context, ops DeviceOps, target *os.File) error {
	return ops.MountRO(ctx, devPath(v.name), target, fsTypeErofs)
}
