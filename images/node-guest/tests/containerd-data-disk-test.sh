#!/bin/bash
# Unit test for containerd-data-disk.sh: containerd's root goes on the host's
# confai-containerd disk only when the staged worker document opts into it;
# otherwise it is a tmpfs. Root-free: fakes /dev and stubs every command that
# touches a device or a mount.
# shellcheck disable=SC2034 # lib.sh's ok() reads CASE.
set -u

TESTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$TESTS_DIR/lib.sh"
SCRIPT=${CONTAINERD_DATA_DISK_SCRIPT:-"$TESTS_DIR/../worker/mkosi.extra/usr/local/bin/containerd-data-disk.sh"}
[[ -x "$SCRIPT" ]] || { echo "script not found: $SCRIPT"; exit 2; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/bin"
for stub in mkdir mount mkfs.ext4 blkid sleep; do
    printf '#!/bin/sh\necho "%s $*" >> "$CALLS"\n' "$stub" > "$WORK/bin/$stub"
done
cat > "$WORK/bin/mountpoint" <<'EOF'
#!/bin/sh
[ -e "$WORK/mounted" ]
EOF
cat > "$WORK/bin/cryptsetup" <<'EOF'
#!/bin/sh
echo "cryptsetup $*" >> "$CALLS"
[ ! -e "$WORK/cryptsetup-fails" ]
EOF
chmod +x "$WORK"/bin/*

# run [OPT_IN_FILE] — the script under the stubs, its opt-in file named only
# when given, as the worker's unit names it and the pod's does not.
run() {
    rm -f "$WORK/calls"
    env -u IMAGE_CACHE_DISK_FILE \
        PATH="$WORK/bin:$PATH" WORK="$WORK" CALLS="$WORK/calls" \
        DEV_ROOT="$WORK/dev" SYS_BLOCK_ROOT="$WORK/sys/block" KEY_FILE="$WORK/key" \
        ${1:+IMAGE_CACHE_DISK_FILE="$1"} \
        "$SCRIPT" >"$WORK/stdout" 2>"$WORK/stderr"
}
# attach_disk — a blank disk with the confai-containerd serial, as virtio-scsi
# names it.
attach_disk() {
    mkdir -p "$WORK/dev/disk/by-id"
    : > "$WORK/dev/sdb"
    ln -sf ../../sdb "$WORK/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_confai-containerd"
}
reset() { rm -rf "${WORK:?}/dev" "$WORK/sys" "$WORK/mounted" "$WORK/cryptsetup-fails" "$WORK/opt-in"; }
called() { grep -q "$1" "$WORK/calls" 2>/dev/null; }
mounted_tmpfs() { called "^mount -t tmpfs .* tmpfs /var/lib/containerd$"; }
opened_disk() { called "^cryptsetup open .* $WORK/dev/sdb containerd$"; }
probed_devices() { called "^blkid" || called "^sleep"; }

CASE="disk attached, no opt-in named"
reset; attach_disk
ok "succeeds" run
ok "mounts tmpfs" mounted_tmpfs
ok "never opens the disk" not called "^cryptsetup"

CASE="disk attached, opt-in false"
reset; attach_disk; printf 'false\n' > "$WORK/opt-in"
ok "succeeds" run "$WORK/opt-in"
ok "mounts tmpfs" mounted_tmpfs
ok "never opens the disk" not called "^cryptsetup"

CASE="disk attached, opt-in file missing"
reset; attach_disk
ok "succeeds" run "$WORK/opt-in"
ok "mounts tmpfs" mounted_tmpfs
ok "never opens the disk" not called "^cryptsetup"

CASE="disk attached, opt-in with other content"
reset; attach_disk; printf 'true \n' > "$WORK/opt-in"
ok "succeeds" run "$WORK/opt-in"
ok "mounts tmpfs" mounted_tmpfs
ok "never opens the disk" not called "^cryptsetup"

CASE="no opt-in, no disk"
reset
ok "succeeds" run
ok "mounts tmpfs" mounted_tmpfs
ok "probes no device" not probed_devices

CASE="disk attached, opt-in true"
reset; attach_disk; printf 'true\n' > "$WORK/opt-in"
ok "succeeds" run "$WORK/opt-in"
ok "opens the disk" opened_disk
ok "lays a filesystem on the mapping" called "^mkfs.ext4 .* /dev/mapper/containerd$"
ok "mounts the mapping" called "^mount -o nodev,nosuid /dev/mapper/containerd /var/lib/containerd$"
ok "mounts no tmpfs" not mounted_tmpfs
ok "removes the key" test ! -e "$WORK/key"

CASE="opt-in true, no disk"
reset; printf 'true\n' > "$WORK/opt-in"
ok "succeeds" run "$WORK/opt-in"
ok "mounts tmpfs" mounted_tmpfs
ok "never opens a disk" not called "^cryptsetup"

CASE="opt-in true, the disk does not open"
reset; attach_disk; printf 'true\n' > "$WORK/opt-in"; : > "$WORK/cryptsetup-fails"
ok "succeeds" run "$WORK/opt-in"
ok "mounts tmpfs" mounted_tmpfs
ok "names the fallback" stderr_has "falling back to tmpfs"

CASE="already mounted"
reset; attach_disk; printf 'true\n' > "$WORK/opt-in"; : > "$WORK/mounted"
ok "succeeds" run "$WORK/opt-in"
ok "mounts nothing" not called "^mount"
ok "never opens the disk" not called "^cryptsetup"

summarize "containerd-data-disk"
