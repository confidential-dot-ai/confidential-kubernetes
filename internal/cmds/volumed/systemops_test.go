package volumed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/volume"
)

func argsAfter(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func hasFlag(args []string, flag string) bool {
	return slices.Contains(args, flag)
}

// Without --hash plain, cryptsetup runs a passphrase hash over the key file in
// plain mode, and the default algorithm is a compile-time choice — so the key
// the image was written with and the key it is opened with would differ, and
// the volume would decrypt to noise with nothing to say why.
func TestCryptOpenUsesTheKeyBytesDirectly(t *testing.T) {
	t.Parallel()
	args := cryptOpenArgs("/dev/vdb", "c8s-crypt-x", true)
	if got := argsAfter(args, "--hash"); got != "plain" {
		t.Fatalf("--hash = %q, want plain", got)
	}
	if got := argsAfter(args, "--keyfile-size"); got != "64" {
		t.Fatalf("--keyfile-size = %q, want 64", got)
	}
}

// The tweak is the sector index; at a larger sector size dm-crypt's numbering
// depends on iv_large_sectors, so this must match what wrote the image.
func TestCryptOpenMatchesTheWriterCipherAndSectorSize(t *testing.T) {
	t.Parallel()
	args := cryptOpenArgs("/dev/vdb", "c8s-crypt-x", true)
	if got := argsAfter(args, "--cipher"); got != "aes-xts-plain64" {
		t.Errorf("--cipher = %q", got)
	}
	if got := argsAfter(args, "--sector-size"); got != "512" {
		t.Errorf("--sector-size = %q, want 512", got)
	}
	if got := argsAfter(args, "--key-size"); got != "512" {
		t.Errorf("--key-size = %q, want 512 bits for a 64-byte key", got)
	}
	if got := argsAfter(args, "--type"); got != "plain" {
		t.Errorf("--type = %q, want plain: a LUKS header is host-writable metadata", got)
	}
}

func TestCryptOpenIsReadOnlyAndTakesTheKeyByFD(t *testing.T) {
	t.Parallel()
	args := cryptOpenArgs("/dev/vdb", "c8s-crypt-x", true)
	if !hasFlag(args, "--readonly") {
		t.Error("mapping is not opened read-only")
	}
	if !hasFlag(args, "--shared") {
		t.Error("immutable mappings cannot reopen a device held by another reader")
	}
	if got := argsAfter(args, "--key-file"); got != "/proc/self/fd/3" {
		t.Errorf("--key-file = %q, want the inherited fd", got)
	}
	// The key must never be an argument: /proc/<pid>/cmdline is readable
	// node-wide.
	for _, a := range args {
		if len(a) == volume.KeyBytes || strings.Contains(a, "=") && len(a) > 80 {
			t.Errorf("argv carries something key-shaped: %q", a)
		}
	}
	if args[len(args)-2] != "/dev/vdb" || args[len(args)-1] != "c8s-crypt-x" {
		t.Errorf("device and mapper are not the trailing positionals: %v", args[len(args)-2:])
	}
}

// A mutable volume's mapping is the writable one by design: no --readonly,
// and no read-only assertion to fail it afterwards.
func TestCryptOpenMutableOmitsReadOnly(t *testing.T) {
	t.Parallel()
	args := cryptOpenArgs("/dev/vdb", "c8s-crypt-x", false)
	if hasFlag(args, "--readonly") {
		t.Error("a writable mapping carries --readonly")
	}
	if hasFlag(args, "--shared") {
		t.Error("a writable mapping permits shared device access")
	}
	if args[len(args)-3] != "--batch-mode" || args[len(args)-2] != "/dev/vdb" || args[len(args)-1] != "c8s-crypt-x" {
		t.Errorf("batch-mode, device and mapper are not the trailing arguments: %v", args[len(args)-3:])
	}

	r := &fakeRunner{}
	err := SystemOps{Run: r.run}.CryptOpen(context.Background(), "/dev/vdb", "c8s-crypt-absent", make([]byte, volume.KeyBytes), false)
	if err != nil {
		t.Fatalf("a writable open ran the read-only assertion: %v", err)
	}
}

func TestMountFlags(t *testing.T) {
	t.Parallel()
	if mountROFlags&unix.MS_RDONLY == 0 {
		t.Error("read-only mount without MS_RDONLY")
	}
	if mountRWFlags&unix.MS_RDONLY != 0 {
		t.Error("writable mount carries MS_RDONLY")
	}
	for _, flag := range []uintptr{unix.MS_NOSUID, unix.MS_NODEV, unix.MS_NOEXEC} {
		if mountRWFlags&flag == 0 || mountROFlags&flag == 0 {
			t.Errorf("hardening flag %d missing (rw=%d ro=%d)", flag, mountRWFlags, mountROFlags)
		}
	}
}

// Every field of the table comes from the blob: reading the geometry from an
// on-disk superblock would reintroduce exactly the host-controlled metadata
// parse that omitting a LUKS header removed. The tree was appended to the
// filesystem before encryption, so data and hash are the same device.
func TestVerityOpenLoadsTheBlobsGeometry(t *testing.T) {
	t.Parallel()
	v := volume.Verity{
		RootHash:   strings.Repeat("ab", 32),
		Salt:       strings.Repeat("cd", 16),
		DataBlocks: 26214400,
		HashOffset: 26214400 * volume.VerityBlockSize,
	}
	const dev = "/dev/mapper/c8s-crypt-x"
	args := verityOpenArgs(dev, "c8s-verity-x", v)

	if args[0] != "create" || args[1] != "c8s-verity-x" {
		t.Fatalf("not a create of the mapper: %v", args[:2])
	}
	if !hasFlag(args, "--readonly") {
		t.Fatal("verity mapping would be created writable")
	}
	want := "0 209715200 verity 1 " + dev + " " + dev + " 4096 4096 26214400 26214400 sha256 " + v.RootHash + " " + v.Salt
	if got := argsAfter(args, "--table"); got != want {
		t.Errorf("table = %q, want %q", got, want)
	}
	if got := argsAfter(args, "--readahead"); got != "8192" {
		t.Errorf("readahead = %q sectors, want 8192 (4 MiB)", got)
	}
}

// A pod reads the root hash its mount is checked against from the UUID, so the
// hash must follow the fixed prefix, and the UUID must still differ between
// two pods, or two volumes of one pod, opening the same tree.
func TestVerityUUIDCarriesTheRootHash(t *testing.T) {
	t.Parallel()
	root := strings.Repeat("ab", 32)
	podA := mapperName(verityKind, testPodUID, "weights")
	podB := mapperName(verityKind, strings.Repeat("b", 36), "weights")
	other := mapperName(verityKind, testPodUID, "weights2")

	got := verityUUID(podA, root)
	if want := "C8S-VERITY-" + root + "-" + testPodUID + "-weights"; got != want {
		t.Fatalf("uuid = %q, want %q", got, want)
	}
	if got == verityUUID(podB, root) || got == verityUUID(other, root) {
		t.Fatal("two mappings of one tree would share a UUID, which the kernel refuses")
	}
	// DM_UUID_LEN is 129 with the terminator; the longest name must fit.
	longest := mapperName(verityKind, testPodUID, strings.Repeat("w", volume.MaxNameLen))
	if n := len(verityUUID(longest, root)); n > 128 {
		t.Fatalf("uuid is %d bytes, over device-mapper's 128", n)
	}
	if got := argsAfter(verityOpenArgs("/dev/vdb", podA, testVerity()), "--uuid"); got != verityUUID(podA, testVerity().RootHash) {
		t.Fatalf("open passes uuid %q", got)
	}
}

// The key goes in an anonymous file: not argv, not a temp file on a
// filesystem, and not stdin, which cryptsetup would treat as a passphrase.
func TestKeyMemfdHoldsTheKeyAndNothingElse(t *testing.T) {
	t.Parallel()
	key := make([]byte, volume.KeyBytes)
	for i := range key {
		key[i] = byte(i)
	}
	f, err := keyMemfd(key)
	if err != nil {
		t.Fatalf("memfd: %v", err)
	}
	defer f.Close()

	// A child opens it afresh; read the same way to confirm the contents.
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != volume.KeyBytes {
		t.Fatalf("memfd holds %d bytes, want %d", len(got), volume.KeyBytes)
	}
	for i := range got {
		if got[i] != key[i] {
			t.Fatalf("byte %d differs", i)
		}
	}

	// It is anonymous: nothing on a filesystem to leak or forget to remove.
	if _, err := os.Stat(f.Name()); err == nil {
		t.Errorf("key file %q exists on a filesystem", f.Name())
	}
}

func TestKeyMemfdRejectsAWrongLengthKey(t *testing.T) {
	t.Parallel()
	if _, err := keyMemfd(make([]byte, 32)); err == nil {
		t.Fatal("accepted a 32-byte key")
	}
}

// A mapping that is not there cannot be confirmed read-only, so the open
// failure is reported rather than treated as a pass.
func TestAssertReadOnlyReportsAnAbsentDevice(t *testing.T) {
	t.Parallel()
	if err := assertReadOnly(t.TempDir(), "c8s-crypt-absent"); err == nil {
		t.Fatal("accepted a mapping that does not exist")
	}
}

// Something that opens but is not a block device has no read-only flag to read.
func TestAssertReadOnlyRejectsANonBlockDevice(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "c8s-crypt-x"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	f.Close()
	if err := assertReadOnly(dir, "c8s-crypt-x"); err == nil {
		t.Fatal("accepted something that is not a block device")
	}
}

var _ DeviceOps = SystemOps{}

// Teardown races kubelet removing the pod directory, so arriving after it is
// the normal case; anything else is a real failure.
func TestUnmountedToleratesAnAlreadyGoneTarget(t *testing.T) {
	t.Parallel()
	for _, err := range []error{nil, unix.EINVAL, unix.ENOENT} {
		if !unmounted(err) {
			t.Errorf("%v treated as a failure", err)
		}
	}
	for _, err := range []error{unix.EPERM, unix.EBUSY, errors.New("boom")} {
		if unmounted(err) {
			t.Errorf("%v treated as success", err)
		}
	}
}

// A missing tool is reported, never swallowed: silently continuing would leave
// the caller believing a mapping exists.
func TestRunReportsAMissingTool(t *testing.T) {
	t.Parallel()
	if err := (SystemOps{}).run(context.Background(), "c8s-no-such-tool-exists", nil); err == nil {
		t.Fatal("a missing tool reported success")
	}
}

func testVerity() volume.Verity {
	return volume.Verity{
		RootHash:   strings.Repeat("ab", 32),
		Salt:       strings.Repeat("cd", 16),
		DataBlocks: 4,
		HashOffset: 4 * volume.VerityBlockSize,
	}
}

// fakeRunner records what the ops asked for and answers as told.
type fakeRunner struct {
	calls  []string
	extra  [][]*os.File
	failOn string
}

func (f *fakeRunner) run(_ context.Context, name string, extra []*os.File, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	f.extra = append(f.extra, extra)
	if f.failOn != "" && strings.Contains(name+" "+strings.Join(args, " "), f.failOn) {
		return []byte("tool said no"), errors.New("exit status 1")
	}
	return nil, nil
}

func TestOpsDelegateToTheRunner(t *testing.T) {
	t.Parallel()
	r := &fakeRunner{}
	ops := SystemOps{Run: r.run}
	ctx := context.Background()

	if err := ops.CryptClose(ctx, "c8s-crypt-x"); err != nil {
		t.Fatalf("crypt close: %v", err)
	}
	if err := ops.VerityClose(ctx, "c8s-verity-x"); err != nil {
		t.Fatalf("verity close: %v", err)
	}
	if err := ops.VerityOpen(ctx, "/dev/mapper/c8s-crypt-x", "c8s-verity-x", testVerity()); err != nil {
		t.Fatalf("verity open: %v", err)
	}

	want := []string{"cryptsetup close c8s-crypt-x", "dmsetup remove c8s-verity-x"}
	for i, w := range want {
		if r.calls[i] != w {
			t.Errorf("call %d = %q, want %q", i, r.calls[i], w)
		}
	}
	if !strings.HasPrefix(r.calls[2], "dmsetup create c8s-verity-x ") {
		t.Errorf("verity open is not a dmsetup create: %q", r.calls[2])
	}
}

// The key reaches cryptsetup on fd 3 and never through argv, where
// /proc/<pid>/cmdline would expose it node-wide.
func TestCryptOpenPassesTheKeyOutOfBand(t *testing.T) {
	t.Parallel()
	r := &fakeRunner{}
	key := make([]byte, volume.KeyBytes)
	// assertReadOnly fails here: there is no real mapping to inspect. The open
	// itself is what this covers.
	_ = SystemOps{Run: r.run}.CryptOpen(context.Background(), "/dev/vdb", "c8s-crypt-x", key, true)

	if len(r.calls) == 0 {
		t.Fatal("cryptsetup was never invoked")
	}
	if strings.Contains(r.calls[0], string(key)) {
		t.Error("the key appeared in argv")
	}
	if len(r.extra[0]) != 1 {
		t.Fatalf("cryptsetup got %d extra files, want the key on fd 3", len(r.extra[0]))
	}
}

// A mapping that cannot be confirmed read-only is torn down rather than left
// for the caller to mount.
func TestCryptOpenClosesAMappingItCannotVerify(t *testing.T) {
	t.Parallel()
	r := &fakeRunner{}
	err := SystemOps{Run: r.run}.CryptOpen(context.Background(), "/dev/vdb", "c8s-crypt-absent", make([]byte, volume.KeyBytes), true)
	if err == nil {
		t.Fatal("an unverifiable mapping was accepted")
	}
	if len(r.calls) != 2 || !strings.HasPrefix(r.calls[1], "cryptsetup close") {
		t.Fatalf("calls = %v, want the open followed by a close", r.calls)
	}
}

func TestCryptOpenReportsAFailedTool(t *testing.T) {
	t.Parallel()
	r := &fakeRunner{failOn: "open"}
	err := SystemOps{Run: r.run}.CryptOpen(context.Background(), "/dev/vdb", "c8s-crypt-x", make([]byte, volume.KeyBytes), true)
	if err == nil || !strings.Contains(err.Error(), "tool said no") {
		t.Fatalf("got %v, want the tool's output", err)
	}
}

func TestExecRunnerDisablesUdevSync(t *testing.T) {
	t.Parallel()
	out, err := execRunner(context.Background(), "printenv", nil, "DM_DISABLE_UDEV")
	if err != nil || strings.TrimSpace(string(out)) != "1" {
		t.Fatalf("DM_DISABLE_UDEV = %q, err = %v", out, err)
	}
}

func TestExecRunnerWiresOutputAndFailure(t *testing.T) {
	t.Parallel()
	out, err := execRunner(context.Background(), "sh", nil, "-c", "echo hello")
	if err != nil || strings.TrimSpace(string(out)) != "hello" {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	if _, err := execRunner(context.Background(), "sh", nil, "-c", "exit 3"); err == nil {
		t.Fatal("a failing tool reported success")
	}
}

// The child opens the memfd afresh, but the handle must not be left mid-file.
func TestKeyMemfdRewindsItsHandle(t *testing.T) {
	t.Parallel()
	f, err := keyMemfd(make([]byte, volume.KeyBytes))
	if err != nil {
		t.Fatalf("memfd: %v", err)
	}
	defer f.Close()
	if at, err := f.Seek(0, io.SeekCurrent); err != nil || at != 0 {
		t.Fatalf("key handle is at %d (err %v), want rewound", at, err)
	}
}

// The mapper name becomes a path opened as root. Callers validate the volume
// name it is built from, but the shape is enforced here too.
func TestAssertReadOnlyRefusesAnythingButABareName(t *testing.T) {
	t.Parallel()
	for _, mapper := range []string{"", "../../etc/shadow", "nested/name", `back\\slash`, "a..b/../c"} {
		if err := assertReadOnly(t.TempDir(), mapper); err == nil || !strings.Contains(err.Error(), "bare name") {
			t.Errorf("assertReadOnly(%q) = %v, want a rejection", mapper, err)
		}
	}
}

// The kernel names each of its device-mapper targets in sysfs, whatever
// /dev/mapper still holds.
func TestMappingOfReadsTheKernelsOwnNames(t *testing.T) {
	t.Parallel()
	sysBlock := t.TempDir()
	sysBlockEntry(t, sysBlock, "dm-0", map[string]string{
		"dm/name": "c8s-crypt-pod-weights\n",
		"dev":     "253:0\n",
		"ro":      "1\n",
	}, "vdb")
	sysBlockEntry(t, sysBlock, "dm-1", map[string]string{"dm/name": "rootvg-swap\n"})
	for _, withoutAName := range []string{"sda", "dm-2"} {
		if err := os.Mkdir(filepath.Join(sysBlock, withoutAName), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if _, found, err := mappingOf(sysBlock, "c8s-crypt-pod-weights"); err != nil || !found {
		t.Errorf("a target the kernel names: found = %v, err = %v; want found", found, err)
	}
	if _, found, err := mappingOf(sysBlock, "c8s-verity-pod-weights"); err != nil || found {
		t.Errorf("a target the kernel does not name: found = %v, err = %v; want not found", found, err)
	}
	if _, _, err := mappingOf(filepath.Join(sysBlock, "absent"), "c8s-crypt-pod-weights"); err == nil {
		t.Error("an unreadable sysfs was read as naming no target")
	}
}

func TestMountedDeviceTellsAMountPointFromAPlainDirectory(t *testing.T) {
	t.Parallel()
	plain := filepath.Join(t.TempDir(), "volume")
	if err := os.Mkdir(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, mounted, err := (SystemOps{}).MountedDevice(t.Context(), plain); err != nil || mounted {
		t.Errorf("a plain directory: mounted = %v, err = %v; want not mounted", mounted, err)
	}
	var proc unix.Stat_t
	if err := unix.Stat("/proc", &proc); err != nil {
		t.Fatal(err)
	}
	if dev, mounted, err := (SystemOps{}).MountedDevice(t.Context(), "/proc"); err != nil || !mounted || dev != proc.Dev {
		t.Errorf("/proc: device %d, mounted = %v, err = %v; want mounted from device %d", dev, mounted, err, proc.Dev)
	}
	if _, mounted, err := (SystemOps{}).MountedDevice(t.Context(), filepath.Join(plain, "absent")); err != nil || mounted {
		t.Errorf("a target that is not there: mounted = %v, err = %v; want not mounted", mounted, err)
	}
	beneathAFile := filepath.Join(plain, "file", "target")
	if err := os.WriteFile(filepath.Join(plain, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (SystemOps{}).MountedDevice(t.Context(), beneathAFile); err == nil {
		t.Error("a target that cannot be looked at was read")
	}
}

// sysBlockEntry writes the kernel's entry for one device-mapper target, with
// the devices under it.
func sysBlockEntry(t *testing.T, sysBlock, device string, files map[string]string, lower ...string) {
	t.Helper()
	entry := filepath.Join(sysBlock, device)
	for name, content := range files {
		path := filepath.Join(entry, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range lower {
		if err := os.MkdirAll(filepath.Join(entry, "slaves", name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMappingOfReadsTheDeviceUnderATarget(t *testing.T) {
	t.Parallel()
	sysBlock := t.TempDir()
	sysBlockEntry(t, sysBlock, "dm-0", map[string]string{
		"dm/name": "writable\n",
		"dev":     "253:0\n",
		"ro":      "0\n",
	}, "vdb")
	sysBlockEntry(t, sysBlock, "dm-1", map[string]string{
		"dm/name": "read-only\n",
		"dev":     "253:1\n",
		"ro":      "1\n",
	}, "vdc")
	sysBlockEntry(t, sysBlock, "dm-2", map[string]string{
		"dm/name": "on-two-devices\n",
		"dev":     "253:2\n",
		"ro":      "0\n",
	}, "vdd", "vde")
	sysBlockEntry(t, sysBlock, "dm-3", map[string]string{
		"dm/name": "on-no-device\n",
		"dev":     "253:3\n",
		"ro":      "0\n",
	})
	sysBlockEntry(t, sysBlock, "dm-4", map[string]string{
		"dm/name": "without-a-flag\n",
		"dev":     "253:4\n",
	}, "vdf")
	sysBlockEntry(t, sysBlock, "dm-5", map[string]string{
		"dm/name":             "stacked\n",
		"dev":                 "253:5\n",
		"ro":                  "1\n",
		"slaves/dm-1/dm/name": "read-only\n",
	})

	if m, _, err := mappingOf(sysBlock, "writable"); err != nil || m.Lower != "/dev/vdb" || m.ReadOnly {
		t.Errorf("a writable target: %+v, err %v; want /dev/vdb, writable", m, err)
	}
	if m, _, err := mappingOf(sysBlock, "read-only"); err != nil || m.Lower != "/dev/vdc" || !m.ReadOnly {
		t.Errorf("a read-only target: %+v, err %v; want /dev/vdc, read-only", m, err)
	}
	if m, _, err := mappingOf(sysBlock, "stacked"); err != nil || m.Lower != "/dev/mapper/read-only" {
		t.Errorf("a target on another: %+v, err %v; want the node of the target under it", m, err)
	}
	for _, mapper := range []string{"on-two-devices", "on-no-device", "without-a-flag"} {
		if m, _, err := mappingOf(sysBlock, mapper); err == nil {
			t.Errorf("%s: answered %+v, want an error", mapper, m)
		}
	}
	if m, found, err := mappingOf(sysBlock, "absent"); err != nil || found {
		t.Errorf("absent: answered %+v, found = %v, err = %v; want not found", m, found, err)
	}
}

// Every file of a filesystem carries the number of the device it is on.
func TestMappingOfReadsTheDeviceNumberAFilesystemOnItCarries(t *testing.T) {
	t.Parallel()
	target := t.TempDir()
	var at unix.Stat_t
	if err := unix.Stat(target, &at); err != nil {
		t.Fatal(err)
	}
	here := fmt.Sprintf("%d:%d\n", unix.Major(at.Dev), unix.Minor(at.Dev))
	sysBlock := t.TempDir()
	sysBlockEntry(t, sysBlock, "dm-0", map[string]string{
		"dm/name": "mounted-here\n",
		"dev":     here,
		"ro":      "0\n",
	}, "vdb")
	sysBlockEntry(t, sysBlock, "dm-1", map[string]string{
		"dm/name": "mounted-elsewhere\n",
		"dev":     "0:0\n",
		"ro":      "0\n",
	}, "vdc")
	sysBlockEntry(t, sysBlock, "dm-2", map[string]string{
		"dm/name": "without-a-number\n",
		"ro":      "0\n",
	}, "vdd")
	sysBlockEntry(t, sysBlock, "dm-3", map[string]string{
		"dm/name": "not-a-number\n",
		"dev":     "dm-3\n",
		"ro":      "0\n",
	}, "vde")

	if m, _, err := mappingOf(sysBlock, "mounted-here"); err != nil || m.Dev != at.Dev {
		t.Errorf("the target's own device: %+v, err = %v; want device %d", m, err, at.Dev)
	}
	if m, _, err := mappingOf(sysBlock, "mounted-elsewhere"); err != nil || m.Dev == at.Dev {
		t.Errorf("another device: %+v, err = %v; want a device other than %d", m, err, at.Dev)
	}
	for _, mapper := range []string{"without-a-number", "not-a-number"} {
		if m, _, err := mappingOf(sysBlock, mapper); err == nil {
			t.Errorf("%s: answered %+v, want an error", mapper, m)
		}
	}
}

// The kernel is asked, not /dev/mapper: a node that has not used device-mapper
// has no targets, and a tree that cannot be read is no answer.
func TestMappingNamesListsEveryTargetTheKernelNames(t *testing.T) {
	t.Parallel()
	sysBlock := t.TempDir()
	sysBlockEntry(t, sysBlock, "dm-1", map[string]string{"dm/name": "c8s-verity-pod-weights\n"})
	sysBlockEntry(t, sysBlock, "dm-0", map[string]string{"dm/name": "c8s-crypt-pod-weights\n"})
	sysBlockEntry(t, sysBlock, "sda", map[string]string{"size": "8\n"})

	names, err := mappingNames(sysBlock)
	if want := []string{"c8s-crypt-pod-weights", "c8s-verity-pod-weights"}; err != nil || !slices.Equal(names, want) {
		t.Errorf("names = %v, err %v; want %v", names, err, want)
	}
	if names, err := mappingNames(t.TempDir()); err != nil || len(names) != 0 {
		t.Errorf("a node with no block device: %v, err %v; want no targets and no error", names, err)
	}
	if _, err := mappingNames(filepath.Join(sysBlock, "absent")); err == nil {
		t.Error("a tree that cannot be read listed no targets")
	}
}
