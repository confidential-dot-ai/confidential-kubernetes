package volumed

import (
	"context"
	"fmt"
	"os"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/volume"
)

// A volumeMode is how one mode builds the device stack above lower, the crypt
// mapping or an unencrypted volume's own device, and mounts its top: an
// immutable volume stacks dm-verity and mounts the verified erofs read-only, a
// mutable one mounts the crypt device itself, writable ext4.
type volumeMode interface {
	// open builds the layers above lower and mounts the top at target.
	open(ctx context.Context, ops DeviceOps, podUID, name, lower string, b volume.Blob, target *os.File) error
	// close unwinds what open built, mount included, and reports whether the
	// mapping it opened closed.
	close(ctx context.Context, ops DeviceOps, podUID, name, target string) error
}

// modeFor selects the stack a mode builds.
func modeFor(mutable bool) volumeMode {
	if mutable {
		return mutableMode{}
	}
	return immutableMode{}
}

// immutableMode stacks dm-verity over lower and mounts the verified device,
// read-only erofs.
type immutableMode struct{}

func (immutableMode) open(ctx context.Context, ops DeviceOps, podUID, name, lower string, b volume.Blob, target *os.File) error {
	verityMapper := mapperName(verityKind, podUID, name)
	if err := ops.VerityOpen(ctx, lower, verityMapper, *b.Verity); err != nil {
		return fmt.Errorf("volumed: open dm-verity: %w", err)
	}
	if err := ops.MountRO(ctx, devPath(verityMapper), target, fsTypeErofs); err != nil {
		_ = ops.VerityClose(ctx, verityMapper)
		return fmt.Errorf("volumed: mount: %w", err)
	}
	return nil
}

func (immutableMode) close(ctx context.Context, ops DeviceOps, podUID, name, target string) error {
	_ = ops.Unmount(ctx, target)
	return ops.VerityClose(ctx, mapperName(verityKind, podUID, name))
}

// mutableMode mounts the crypt device itself, writable ext4: there is no
// integrity layer to build or unwind.
type mutableMode struct{}

func (mutableMode) open(ctx context.Context, ops DeviceOps, _, _, lower string, _ volume.Blob, target *os.File) error {
	if err := ops.MountRW(ctx, lower, target, fsTypeExt4); err != nil {
		return fmt.Errorf("volumed: mount: %w", err)
	}
	return nil
}

func (mutableMode) close(ctx context.Context, ops DeviceOps, _, _, target string) error {
	_ = ops.Unmount(ctx, target)
	return nil
}
