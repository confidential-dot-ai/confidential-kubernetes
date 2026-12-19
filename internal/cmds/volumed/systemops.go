package volumed

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/volume"
)

// The only two filesystems a volume can hold: erofs under dm-verity for an
// immutable volume, writable ext4 for a mutable one. The opener picks from the
// validated blob's mode — a filesystem type read from the request would be a
// host-chosen argument to mount(2).
const (
	fsTypeErofs = "erofs"
	fsTypeExt4  = "ext4"
)

// keyFD is where the key file lands in the child. exec.Cmd.ExtraFiles starts at
// 3, and cryptsetup opens it by path.
const keyFD = 3

// Runner executes one device tool, with extra files handed to the child from fd
// 3 up. It exists so the orchestration and its failure paths are testable
// without cryptsetup and device-mapper.
type Runner func(ctx context.Context, name string, extra []*os.File, args ...string) ([]byte, error)

// SystemOps is the real DeviceOps: cryptsetup, veritysetup, and mount(2).
type SystemOps struct {
	// Run executes the device tools; nil uses execRunner.
	Run Runner
}

// CryptOpen creates the plain dm-crypt mapping.
//
// Plain, not LUKS: there is no header on the device, so every parameter comes
// from the key blob and none from bytes the host can rewrite.
//
// An immutable volume's mapping must be read-only at the device layer, not
// only at the mount: a writable mapping lets anything on the node write
// plaintext through it, producing ciphertext under the real key on
// host-visible storage. A mutable volume's is the writable one by design.
func (s SystemOps) CryptOpen(ctx context.Context, device, mapper string, key []byte, readOnly bool) error {
	keyFile, err := keyMemfd(key)
	if err != nil {
		return err
	}
	defer keyFile.Close()

	if err := s.run(ctx, "cryptsetup", []*os.File{keyFile}, cryptOpenArgs(device, mapper, readOnly)...); err != nil {
		return err
	}
	if !readOnly {
		return nil
	}
	if err := assertReadOnly(mapperDir, mapper); err != nil {
		_ = s.CryptClose(ctx, mapper)
		return err
	}
	return nil
}

func (s SystemOps) CryptClose(ctx context.Context, mapper string) error {
	return s.run(ctx, "cryptsetup", nil, "close", mapper)
}

// VerityOpen creates the dm-verity mapping over the crypt device, or over an
// unencrypted volume's own device.
//
// Data and hash device are the same device: the tree was appended to the
// filesystem, before any encryption, so it sits at HashOffset within the
// image dataDev presents.
//
// dmsetup loads the table rather than veritysetup, because veritysetup cannot
// set the device-mapper UUID, and the UUID is where the root hash is published
// (see verityUUID).
func (s SystemOps) VerityOpen(ctx context.Context, dataDev, mapper string, v volume.Verity) error {
	return s.run(ctx, "dmsetup", nil, verityOpenArgs(dataDev, mapper, v)...)
}

func (s SystemOps) VerityClose(ctx context.Context, mapper string) error {
	return s.run(ctx, "dmsetup", nil, "remove", mapper)
}

// The hardening every volume mount gets, with and without the read-only flag
// an immutable volume adds.
const (
	mountROFlags uintptr = unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	mountRWFlags uintptr = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
)

// MountRO mounts the opened device read-only at the target handle; MountRW
// mounts it writable.
//
// The syscall is made directly rather than through mount(8): the target is an
// open handle, and passing /proc/self/fd to a subprocess would reopen it by
// path in a process that does not hold it.
func (SystemOps) MountRO(_ context.Context, source string, target *os.File, fsType string) error {
	return doMount(source, target, fsType, mountROFlags)
}

func (SystemOps) MountRW(_ context.Context, source string, target *os.File, fsType string) error {
	return doMount(source, target, fsType, mountRWFlags)
}

func doMount(source string, target *os.File, fsType string, flags uintptr) error {
	if err := unix.Mount(source, ProcPath(target), fsType, flags, ""); err != nil {
		return fmt.Errorf("mount %s at %s: %w", source, target.Name(), err)
	}
	return nil
}

// Mappings names every device-mapper target the kernel has, which is the only
// record of a volume stack that outlives the process that opened it.
func (SystemOps) Mappings(_ context.Context) ([]string, error) {
	return mappingNames(sysBlockDir)
}

// MappingOf reads the kernel's own entry for the target. A node under
// /dev/mapper is made and removed by the tools, so one can outlive its target.
func (SystemOps) MappingOf(_ context.Context, mapper string) (Mapping, bool, error) {
	return mappingOf(sysBlockDir, mapper)
}

// sysBlockDir is where the kernel lists block devices. A device-mapper target
// carries its name in dm/name beneath its entry.
const sysBlockDir = "/sys/class/block"

func mappingNames(sysBlock string) ([]string, error) {
	entries, err := mappingEntries(sysBlock)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(entries)), nil
}

// mappingEntries returns the kernel's entry for every device-mapper target,
// by the target's name.
func mappingEntries(sysBlock string) (map[string]string, error) {
	devices, err := os.ReadDir(sysBlock)
	if err != nil {
		return nil, fmt.Errorf("volumed: read %s: %w", sysBlock, err)
	}
	entries := map[string]string{}
	for _, device := range devices {
		entry := filepath.Join(sysBlock, device.Name())
		name, err := os.ReadFile(filepath.Join(entry, "dm", "name"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("volumed: read the name of %s: %w", device.Name(), err)
		}
		entries[strings.TrimSpace(string(name))] = entry
	}
	return entries, nil
}

// mappingOf reads a target's entry: dev holds its device number, slaves names
// the devices under it, and ro is 0 while it is writable.
func mappingOf(sysBlock, mapper string) (Mapping, bool, error) {
	entries, err := mappingEntries(sysBlock)
	if err != nil {
		return Mapping{}, false, err
	}
	entry, found := entries[mapper]
	if !found {
		return Mapping{}, false, nil
	}
	dev, err := deviceNumber(entry, mapper)
	if err != nil {
		return Mapping{}, false, err
	}
	lower, err := lowerDevice(entry, mapper)
	if err != nil {
		return Mapping{}, false, err
	}
	readOnly, err := readOnlyFlag(entry, mapper)
	if err != nil {
		return Mapping{}, false, err
	}
	mapping := Mapping{
		Dev:      dev,
		Lower:    lower,
		ReadOnly: readOnly,
	}
	return mapping, true, nil
}

// deviceNumber reads the "major:minor" the kernel gives a target.
func deviceNumber(entry, mapper string) (uint64, error) {
	number, err := os.ReadFile(filepath.Join(entry, "dev"))
	if err != nil {
		return 0, fmt.Errorf("volumed: read the device number of %s: %w", mapper, err)
	}
	var major, minor uint32
	if _, err := fmt.Sscanf(strings.TrimSpace(string(number)), "%d:%d", &major, &minor); err != nil {
		return 0, fmt.Errorf("volumed: parse the device number of %s: %w", mapper, err)
	}
	return unix.Mkdev(major, minor), nil
}

// lowerDevice names the one device a target sits on: a disk as SerialDevices
// spells one, and a mapping by its node, as volumed names it when it stacks
// on one.
func lowerDevice(entry, mapper string) (string, error) {
	lower, err := os.ReadDir(filepath.Join(entry, "slaves"))
	if err != nil {
		return "", fmt.Errorf("volumed: read the devices under %s: %w", mapper, err)
	}
	if len(lower) != 1 {
		return "", fmt.Errorf("volumed: %s sits on %d devices, want 1", mapper, len(lower))
	}
	under, err := os.ReadFile(filepath.Join(entry, "slaves", lower[0].Name(), "dm", "name"))
	switch {
	case err == nil:
		return devPath(strings.TrimSpace(string(under))), nil
	case errors.Is(err, os.ErrNotExist):
		return filepath.Join("/dev", lower[0].Name()), nil
	default:
		return "", fmt.Errorf("volumed: read what %s sits on: %w", mapper, err)
	}
}

func readOnlyFlag(entry, mapper string) (bool, error) {
	ro, err := os.ReadFile(filepath.Join(entry, "ro"))
	if err != nil {
		return false, fmt.Errorf("volumed: read the read-only flag of %s: %w", mapper, err)
	}
	return strings.TrimSpace(string(ro)) != "0", nil
}

// MountedDevice compares the filesystem at target with its parent's: they
// differ where something is mounted. Nothing is mounted at a target that is
// not there.
func (SystemOps) MountedDevice(_ context.Context, target string) (uint64, bool, error) {
	at, found, err := deviceOf(target)
	if err != nil || !found {
		return 0, false, err
	}
	above, found, err := deviceOf(filepath.Dir(target))
	if err != nil || !found {
		return 0, false, err
	}
	return at, at != above, nil
}

// deviceOf returns the device number of the filesystem a path is on, and false
// when the path is not there.
func deviceOf(path string) (uint64, bool, error) {
	var st unix.Stat_t
	err := unix.Stat(path, &st)
	if errors.Is(err, unix.ENOENT) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("volumed: stat %s: %w", path, err)
	}
	return st.Dev, true, nil
}

// Unmount detaches the mount. MNT_DETACH so a mount still busy is removed from
// the tree rather than left for kubelet to trip over while tearing the pod down.
func (SystemOps) Unmount(_ context.Context, target string) error {
	if err := unix.Unmount(target, unix.MNT_DETACH); !unmounted(err) {
		return fmt.Errorf("unmount %s: %w", target, err)
	}
	return nil
}

// unmounted reports whether the target is gone, treating "was never mounted"
// and "no longer there" as success. Teardown races kubelet removing the pod
// directory, so arriving second is the normal case, not a failure.
func unmounted(err error) bool {
	return err == nil || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT)
}

// cryptOpenArgs builds the plain-mode open.
//
// Every parameter is explicit, and two of them are load-bearing:
//
//   - --hash plain uses the key file's bytes as the key. Without it cryptsetup
//     runs a passphrase hash over them in plain mode, and the default algorithm
//     is a compile-time choice — so the key the device was written with and the
//     key it is opened with would differ silently.
//   - --sector-size 512 matches what wrote the image. For aes-xts-plain64 the
//     tweak is the sector index, and at a larger sector size the numbering
//     depends on iv_large_sectors.
func cryptOpenArgs(device, mapper string, readOnly bool) []string {
	args := []string{
		"open",
		"--type", "plain",
		"--hash", "plain",
		"--key-file", fmt.Sprintf("/proc/self/fd/%d", keyFD),
		"--keyfile-size", strconv.Itoa(volume.KeyBytes),
		"--cipher", "aes-xts-plain64",
		"--key-size", strconv.Itoa(volume.KeyBytes * 8),
		"--sector-size", strconv.Itoa(volume.SectorSize),
	}
	if readOnly {
		// Each pod has its own mapping. Immutable readers may share the same
		// ciphertext device, including while another pod remains mounted.
		// Without --shared cryptsetup refuses a replacement pod's open.
		// Mutable mappings keep cryptsetup's exclusive device check.
		args = append(args, "--readonly", "--shared")
	}
	return append(args, "--batch-mode", device, mapper)
}

// verityReadAheadSectors is the verity mapping's read-ahead, 4 MiB in 512-byte
// sectors. Volumes are read in large sequential runs (model weights), and a
// mapping's default of 128 KiB leaves dm-verity's throughput well below what a
// larger window gets.
const verityReadAheadSectors = 8192

// verityUUIDPrefix starts the device-mapper UUID of every verity mapping
// volumed creates. The 64 hex characters after it are the root hash the
// mapping checks.
const verityUUIDPrefix = "C8S-VERITY-"

// verityUUID publishes the root hash a mapping checks, as
// C8S-VERITY-<root hash>-<pod UID>-<volume name>. A pod can read it at
// /sys/dev/block/<major:minor>/dm/uuid for the device under its mount, and so
// learn which tree its reads are checked against. The kernel fixes a UUID when
// the mapping is created, and refuses a second mapping with the same one, so
// the pod and volume that already make the mapper name unique follow the hash.
func verityUUID(mapper, rootHash string) string {
	return verityUUIDPrefix + rootHash + "-" + strings.TrimPrefix(mapper, "c8s-"+verityKind+"-")
}

// verityTable is the dm-verity target over the whole data area, in the format
// veritysetup open --no-superblock loads: version 1, data and hash on the same
// device, the hash tree starting at HashOffset.
//
// Every field comes from the attested blob, none from a superblock the host
// writes, and the blob's validation keeps each one a number or hex.
func verityTable(dataDev string, v volume.Verity) string {
	const sectorsPerBlock = volume.VerityBlockSize / 512
	return fmt.Sprintf("0 %d verity 1 %s %s %d %d %d %d sha256 %s %s",
		v.DataBlocks*sectorsPerBlock, dataDev, dataDev,
		volume.VerityBlockSize, volume.VerityBlockSize,
		v.DataBlocks, v.HashOffset/volume.VerityBlockSize, v.RootHash, v.Salt)
}

// verityOpenArgs builds the dmsetup create for the verity mapping.
//
// No --shared equivalent is needed: the kernel lets several device-mapper
// targets hold one device, and the exclusive check --shared turns off is
// cryptsetup's own. Pods reading one unencrypted disk each stack their mapping
// straight on it.
func verityOpenArgs(dataDev, mapper string, v volume.Verity) []string {
	return []string{
		"create", mapper,
		"--readonly",
		"--uuid", verityUUID(mapper, v.RootHash),
		"--readahead", strconv.Itoa(verityReadAheadSectors),
		"--table", verityTable(dataDev, v),
	}
}

// keyMemfd puts the key in an anonymous file for the child to open.
//
// Not argv (/proc/<pid>/cmdline is readable node-wide), and not a temp file
// (which would put the key on a filesystem). Not stdin either: cryptsetup
// treats a key read from stdin as a passphrase to hash.
func keyMemfd(key []byte) (*os.File, error) {
	if len(key) != volume.KeyBytes {
		return nil, fmt.Errorf("volumed: key is %d bytes, want %d", len(key), volume.KeyBytes)
	}
	fd, err := unix.MemfdCreate("c8s-volume-key", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("volumed: memfd_create: %w", err)
	}
	f := os.NewFile(uintptr(fd), "c8s-volume-key")
	if _, err := f.Write(key); err != nil {
		f.Close()
		return nil, fmt.Errorf("volumed: write key: %w", err)
	}
	// The child opens the memfd afresh through /proc/self/fd, which starts at
	// offset zero, but rewind so the handle is not left mid-file.
	if _, err := f.Seek(0, 0); err != nil {
		f.Close()
		return nil, fmt.Errorf("volumed: rewind key: %w", err)
	}
	return f, nil
}

// assertReadOnly refuses a mapping the kernel reports as writable, rather than
// trusting that --readonly was honoured.
//
// The name is built from an already-validated volume name and pod UID, but this
// is where it becomes a path opened as root, so the bare-name shape is enforced
// here rather than assumed of the caller.
func assertReadOnly(dir, mapper string) error {
	if mapper == "" || strings.ContainsAny(mapper, `/\`) || strings.Contains(mapper, "..") {
		return fmt.Errorf("volumed: mapper name %q is not a bare name", mapper)
	}
	device := filepath.Join(dir, mapper)
	f, err := os.OpenFile(device, os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("volumed: open %s: %w", device, err)
	}
	defer f.Close()
	ro, err := unix.IoctlGetInt(int(f.Fd()), unix.BLKROGET)
	if err != nil {
		return fmt.Errorf("volumed: read %s read-only flag: %w", device, err)
	}
	if ro != 1 {
		return fmt.Errorf("volumed: %s opened writable", device)
	}
	return nil
}

func (s SystemOps) run(ctx context.Context, name string, extra []*os.File, args ...string) error {
	run := s.Run
	if run == nil {
		run = execRunner
	}
	if out, err := run(ctx, name, extra, args...); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func execRunner(ctx context.Context, name string, extra []*os.File, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.ExtraFiles = extra
	// No udev services dm events in the guest; without this the dm handshake blocks forever (see scratch-setup.sh).
	cmd.Env = append(os.Environ(), "DM_DISABLE_UDEV=1")
	return cmd.CombinedOutput()
}
