#!/usr/bin/env bash
# Run the root disk gate against a small GPT disk and stubbed verity and erofs tools.
set -euo pipefail
test_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
gate="$test_dir/../root-disk-invariants.sh"
fixture=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf -- "$fixture"' EXIT
export ROOT_DISK_FIXTURE="$fixture"
kernel_release=6.18.67
tests=0

sector_bytes=512
partition_bytes=4096
partition_sectors=$((partition_bytes / sector_bytes))
data_start=2048
verity_start=$((data_start + partition_sectors))
hash_start=$((verity_start + partition_sectors))
disk_sectors=4096

fail() { echo "FAIL: $*" >&2; exit 1; }

# The stub root hash is the SHA-256 of the data and verity copies; erofs stubs read only the data copy.
write_stubs() {
  mkdir "$fixture/bin"
  cat >"$fixture/bin/veritysetup" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  verify) [ "$(cat "$2" "$3" | sha256sum | cut -c1-64)" = "$4" ] ;;
  dump) printf 'Data blocks:     \t%s\nData block size: \t512 [bytes]\n' "$(cat "$ROOT_DISK_FIXTURE/verity-data-blocks")" ;;
  *) exit 1 ;;
esac
EOF
  cat >"$fixture/bin/fsck.erofs" <<'EOF'
#!/usr/bin/env bash
if [ "$2 $3" != "--no-preserve-owner --preserve-perms" ] || [ -e "$ROOT_DISK_FIXTURE/erofs-corrupt" ] \
  || ! cmp -s "$4" "$ROOT_DISK_FIXTURE/data"; then
  exit 1
fi
cp -a "$ROOT_DISK_FIXTURE/tree" "${1#--extract=}"
EOF
  cat >"$fixture/bin/dump.erofs" <<'EOF'
#!/usr/bin/env bash
cmp -s "$2" "$ROOT_DISK_FIXTURE/data" || exit 1
path="$ROOT_DISK_FIXTURE/tree${1#--path=}"
parent=$(dirname "$path")
if [ "$(cd "$parent" 2>/dev/null && pwd -P)" != "$parent" ]; then type=
elif [ -L "$path" ]; then type="symlink file"
elif [ -d "$path" ]; then type=directory
elif [ -f "$path" ]; then type="regular file"
fi
[ -n "$type" ] || { echo "<E> erofs: read inode failed @ ${1#--path=}" >&2; exit 0; }
printf 'Path : %s\nSize: %s  On-disk size: %s  %s\n' "${1#--path=}" "$(stat -c %s "$path")" "$(stat -c %s "$path")" "$type"
printf 'Uid: %s   Gid: %s  Access: %04o/rwx\n' "$(cat "$ROOT_DISK_FIXTURE/uid")" "$(cat "$ROOT_DISK_FIXTURE/gid")" \
  $((8#$(stat -c %a "$path") & 8#777))
EOF
  chmod +x "$fixture/bin/"*
}

write_table() {
  local hash_slot=$1
  sfdisk --quiet "$fixture/disk.raw" <<EOF
label: gpt
1: start=$data_start, size=$partition_sectors, name=confai-root-data
2: start=$verity_start, size=$partition_sectors, name=confai-root-verity
$hash_slot: start=$hash_start, size=$partition_sectors, name=confai-root-hash
EOF
}

write_disk() {
  local hash
  head -c "$partition_bytes" /dev/zero | tr '\0' D >"$fixture/data"
  head -c "$partition_bytes" /dev/zero | tr '\0' V >"$fixture/verity"
  hash=$(cat "$fixture/data" "$fixture/verity" | sha256sum | cut -c1-64)
  { printf '%s' "$hash"; head -c $((partition_bytes - 64)) /dev/zero; } >"$fixture/hash"
  truncate -s $((disk_sectors * sector_bytes)) "$fixture/disk.raw"
  write_table 3
  dd if="$fixture/data" of="$fixture/disk.raw" bs="$sector_bytes" seek="$data_start" conv=notrunc status=none
  dd if="$fixture/verity" of="$fixture/disk.raw" bs="$sector_bytes" seek="$verity_start" conv=notrunc status=none
  dd if="$fixture/hash" of="$fixture/disk.raw" bs="$sector_bytes" seek="$hash_start" conv=notrunc status=none
  echo "$partition_sectors" >"$fixture/verity-data-blocks"
}

write_tree() {
  local root="$fixture/tree" not_a_module=usr/lib/systemd/catalog/systemd.ko.catalog
  mkdir -p "$root/usr/lib/confai/state.d" "$root/boot/loader" "$root/$(dirname "$not_a_module")"
  touch "$root/usr/lib/confai/state.d/00-base.conf" "$root/$not_a_module"
  [ "$1" = worker ] || return 0
  touch "$root/usr/lib/confai/state.d/60-worker.conf"
  mkdir -p "$root/usr/lib/modules/$kernel_release/extra" "$root/usr/lib/firmware/nvidia"
  chmod 0755 "$root/usr/lib/modules/$kernel_release/extra" "$root/usr/lib/firmware/nvidia"
  touch "$root/usr/lib/modules/$kernel_release/modules.dep"
}

reset_fixture() {
  rm -rf -- "$fixture"
  mkdir "$fixture" "$fixture/tmp[1]"
  write_stubs
  write_disk
  write_tree "$1"
  echo 0 >"$fixture/uid"
  echo 0 >"$fixture/gid"
}

run_gate() {
  PATH="$fixture/bin:$PATH" TMPDIR="$fixture/tmp[1]" bash "$gate" "$@" >"$fixture/output" 2>&1
}

run_gate_with_only_the_fixture_tools() {
  PATH="$fixture/bin" "$BASH" "$gate" "$@" >"$fixture/output" 2>&1
}

run_role() {
  case "$1" in
    ta) run_gate "$fixture/disk.raw" ta ;;
    worker) run_gate "$fixture/disk.raw" worker "$kernel_release" ;;
  esac
}

accepts() {
  reset_fixture "$1"
  run_role "$1" || { cat "$fixture/output"; fail "a $1 root disk meeting every rule was refused"; }
  tests=$((tests + 1))
}

expect_refusal() {
  local name=$1 expected=$2
  shift 2
  if "$@"; then fail "$name was accepted"; fi
  grep '^::error::' "$fixture/output" | grep -Fq "$expected" || {
    cat "$fixture/output"
    fail "$name failed for an unrelated reason"
  }
  tests=$((tests + 1))
}

# Usage: rejects <role> <name> <expected error> <mutation> [mutation args...]
rejects() {
  local role=$1 name=$2 expected=$3 mutation=$4
  shift 4
  reset_fixture "$role"
  "$mutation" "$@"
  expect_refusal "$name" "$expected" run_role "$role"
}

rejects_args() {
  local name=$1 expected=$2
  shift 2
  reset_fixture worker
  expect_refusal "$name" "$expected" run_gate "$@"
}

write_disk_text() {
  printf '%s' "$2" | dd of="$fixture/disk.raw" bs=1 seek="$1" conv=notrunc status=none
}

drop_partition_table() { : >"$fixture/disk.raw"; }
swap_data_and_verity() {
  sfdisk --quiet --part-label "$fixture/disk.raw" 1 confai-root-verity
  sfdisk --quiet --part-label "$fixture/disk.raw" 2 confai-root-data
}
add_fourth_partition() {
  echo "start=$((hash_start + partition_sectors)), size=$partition_sectors, name=esp" \
    | sfdisk --quiet --append "$fixture/disk.raw"
}
drop_hash_partition() { sfdisk --quiet --delete "$fixture/disk.raw" 3; }
rename_data_partition() { sfdisk --quiet --part-label "$fixture/disk.raw" 1 root-x86-64; }
move_hash_partition_to_slot_4() { write_table 4; }
grow_hash_partition() {
  echo "start=$hash_start, size=$((2 * partition_sectors))" | sfdisk --quiet -N 3 "$fixture/disk.raw"
}
write_uppercase_root_hash() { write_disk_text $((hash_start * sector_bytes)) "$(printf 'A%.0s' {1..64})"; }
set_hash_tail_byte() { write_disk_text $((hash_start * sector_bytes + partition_bytes - 1)) x; }
change_data_byte() { write_disk_text $((data_start * sector_bytes)) x; }
rewrite_partition_table() {
  printf '#!/usr/bin/env bash\n"%s" "$@" | jq %q\n' "$(command -v sfdisk)" "$1" >"$fixture/bin/sfdisk"
  chmod +x "$fixture/bin/sfdisk"
}
cover_one_data_block_less() { echo $((partition_sectors - 1)) >"$fixture/verity-data-blocks"; }
corrupt_erofs() { touch "$fixture/erofs-corrupt"; }
drop_base_state_list() { rm "$fixture/tree/usr/lib/confai/state.d/00-base.conf"; }
drop_worker_state_list() { rm "$fixture/tree/usr/lib/confai/state.d/60-worker.conf"; }
make_base_state_list_a_directory() {
  rm "$fixture/tree/usr/lib/confai/state.d/00-base.conf"
  mkdir "$fixture/tree/usr/lib/confai/state.d/00-base.conf"
}
make_base_state_list_a_symlink() {
  mv "$fixture/tree/usr/lib/confai/state.d/00-base.conf" "$fixture/tree/usr/lib/confai/base.conf"
  ln -s ../base.conf "$fixture/tree/usr/lib/confai/state.d/00-base.conf"
}
move_state_lists_behind_a_symlink() {
  mv "$fixture/tree/usr/lib/confai/state.d" "$fixture/tree/usr/lib/state.d"
  ln -s ../state.d "$fixture/tree/usr/lib/confai/state.d"
}
add_unified_kernel_image() {
  mkdir -p "$fixture/tree/boot/EFI/Linux"
  touch "$fixture/tree/boot/EFI/Linux/c8s.efi"
}
link_unified_kernel_image() {
  local hidden="$fixture/tree/usr/lib/hidden"
  mkdir -p "$hidden/boot/EFI/Linux"
  touch "$hidden/boot/EFI/Linux/c8s.efi"
  rm -rf "$fixture/tree/boot"
  mkdir -p "$fixture/tree/$(dirname "$1")"
  ln -s "$hidden/$1" "$fixture/tree/$1"
}
drop_module_mountpoint() { rmdir "$fixture/tree/usr/lib/modules/$kernel_release/extra"; }
make_module_mountpoint_a_file() { local d="$fixture/tree/usr/lib/modules/$kernel_release/extra"; rmdir "$d"; install -m 0755 /dev/null "$d"; }
drop_firmware_mountpoint() { rmdir "$fixture/tree/usr/lib/firmware/nvidia"; }
fill_firmware_mountpoint() { touch "$fixture/tree/usr/lib/firmware/nvidia/gsp.bin"; }
fill_module_mountpoint() { mkdir "$fixture/tree/usr/lib/modules/$kernel_release/extra/nvidia"; }
own_mountpoints_by_user() { echo 1000 >"$fixture/uid"; }
own_mountpoints_by_group() { echo 1000 >"$fixture/gid"; }
set_module_mountpoint_mode() { chmod "$1" "$fixture/tree/usr/lib/modules/$kernel_release/extra"; }
make_firmware_mountpoint_a_symlink() {
  rmdir "$fixture/tree/usr/lib/firmware/nvidia"
  ln -s ../../../tmp "$fixture/tree/usr/lib/firmware/nvidia"
}
add_kernel_module() { touch "$fixture/tree/usr/lib/modules/$kernel_release/nvidia$1"; }
add_kernel_module_named_like_a_command() { touch "$fixture/tree/usr/lib/x%"$'\r\n'"::warning::y.ko"; }

rejects_a_module_name_as_one_error_line() {
  rejects worker "a kernel module whose name holds %, CR and LF" "found: usr/lib/x%25%0D%0A::warning::y.ko" \
    add_kernel_module_named_like_a_command
  [ "$(grep -c '^::' "$fixture/output")" -eq 1 ] || fail "a module name reached the log as a second command"
}

rejects_a_runner_without_veritysetup() {
  reset_fixture ta
  rm "$fixture/bin/veritysetup"
  ln -s "$(command -v sfdisk)" "$(command -v jq)" "$fixture/bin/"
  expect_refusal "a runner without veritysetup" "needs veritysetup on PATH" \
    run_gate_with_only_the_fixture_tools "$fixture/disk.raw" ta
}

accepts ta
accepts worker

rejects_args "an unknown role" "usage:" "$fixture/disk.raw" gpu
rejects_args "a worker without a kernel release" "usage:" "$fixture/disk.raw" worker
rejects_args "a ta disk with a kernel release" "usage:" "$fixture/disk.raw" ta "$kernel_release"
rejects_args "a kernel release that leaves the modules directory" \
  "must be one directory name that starts with a digit" "$fixture/disk.raw" worker "../$kernel_release"
rejects_args "a missing disk" "is not a file" "$fixture/missing.raw" ta
rejects_a_runner_without_veritysetup

for role in ta worker; do
  rejects "$role" "a $role disk without a partition table" "has no readable partition table" drop_partition_table
  rejects "$role" "a $role disk with verity before data" \
    "must hold exactly confai-root-data, confai-root-verity and confai-root-hash" swap_data_and_verity
  rejects "$role" "a $role disk with a fourth partition" \
    "must hold exactly confai-root-data" add_fourth_partition
  rejects "$role" "a $role disk without a root hash partition" \
    "must hold exactly confai-root-data" drop_hash_partition
  rejects "$role" "a $role disk with a renamed data partition" \
    "must hold exactly confai-root-data" rename_data_partition
  rejects "$role" "a $role disk with the root hash in partition 4" \
    "must hold them as partitions 1, 2 and 3, got: 1 2 4" move_hash_partition_to_slot_4
  rejects "$role" "a $role root hash partition that ends past the disk" "partition 3 ends past the end of" \
    rewrite_partition_table ".partitiontable.partitions[2].size = $disk_sectors"
  rejects "$role" "a $role partition table without a sector size" "cannot read where partition 1" \
    rewrite_partition_table "del(.partitiontable.sectorsize)"
  rejects "$role" "a $role root hash partition of 8 KiB" \
    "confai-root-hash must be 4096 bytes" grow_hash_partition
  rejects "$role" "a $role root hash in uppercase hex" \
    "must start with 64 lowercase hex characters" write_uppercase_root_hash
  rejects "$role" "a $role root hash partition with a non-zero tail byte" \
    "must hold only zero bytes after the root hash" set_hash_tail_byte
  rejects "$role" "a $role data partition that does not match the root hash" \
    "does not hold the verity root hash" change_data_byte
  rejects "$role" "a $role verity tree over part of the data partition" \
    "the verity tree must cover all of confai-root-data" cover_one_data_block_less
  rejects "$role" "a $role data partition that is not a readable erofs" \
    "is not a readable erofs root" corrupt_erofs
  rejects "$role" "a $role root without the base state list" \
    "must hold the regular file usr/lib/confai/state.d/00-base.conf" drop_base_state_list
  rejects "$role" "a $role base state list that is a directory" \
    "must hold the regular file usr/lib/confai/state.d/00-base.conf" make_base_state_list_a_directory
  rejects "$role" "a $role base state list that is a symlink" \
    "must hold the regular file usr/lib/confai/state.d/00-base.conf" make_base_state_list_a_symlink
  rejects "$role" "a $role state list directory behind a symlink" \
    "must hold the regular file usr/lib/confai/state.d/00-base.conf" move_state_lists_behind_a_symlink
  rejects "$role" "a $role root with a unified kernel image" \
    "must hold nothing under boot/EFI/Linux" add_unified_kernel_image
  for link in boot boot/EFI boot/EFI/Linux; do
    rejects "$role" "a $role root with a unified kernel image behind a symlink at $link" \
      "must hold no symlink at boot, boot/EFI or boot/EFI/Linux" link_unified_kernel_image "$link"
  done
done

rejects worker "a worker root without the worker state list" \
  "must hold the regular file usr/lib/confai/state.d/60-worker.conf" drop_worker_state_list
rejects worker "a worker root without the module mountpoint" \
  "must hold usr/lib/modules/$kernel_release/extra as a directory owned by root:root with mode 0755" \
  drop_module_mountpoint
rejects worker "a module mountpoint that is a file" \
  "must hold usr/lib/modules/$kernel_release/extra as a directory" make_module_mountpoint_a_file
rejects worker "a worker root without the firmware mountpoint" \
  "must hold usr/lib/firmware/nvidia as a directory" drop_firmware_mountpoint
rejects worker "a worker root with firmware in the mountpoint" \
  "must hold usr/lib/firmware/nvidia empty" fill_firmware_mountpoint
rejects worker "a worker root with a directory in the module mountpoint" \
  "must hold usr/lib/modules/$kernel_release/extra empty" fill_module_mountpoint
rejects worker "worker mountpoints owned by a user" \
  "as a directory owned by root:root with mode 0755" own_mountpoints_by_user
rejects worker "worker mountpoints owned by a group" \
  "as a directory owned by root:root with mode 0755" own_mountpoints_by_group
rejects worker "a group-writable module mountpoint" \
  "as a directory owned by root:root with mode 0755" set_module_mountpoint_mode 0775
rejects worker "a module mountpoint with the sticky bit" \
  "as a directory owned by root:root with mode 0755" set_module_mountpoint_mode 1755
rejects worker "a firmware mountpoint that is a symlink" \
  "must hold usr/lib/firmware/nvidia as a directory" make_firmware_mountpoint_a_symlink
for suffix in .ko .ko.gz .ko.xz .ko.zst; do
  rejects worker "a worker root with a $suffix kernel module" \
    "must hold no kernel module, found: usr/lib/modules/$kernel_release/nvidia$suffix" add_kernel_module "$suffix"
done
rejects_a_module_name_as_one_error_line

echo "$tests root disk invariant assertions passed"
