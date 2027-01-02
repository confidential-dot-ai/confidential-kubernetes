#!/usr/bin/env bash
# Checks one built root disk offline: its partitions, its root hash partition and the
# verified root's contents. Prints each broken rule as a GitHub ::error:: annotation.
# Needs sfdisk, jq, veritysetup and erofs-utils, and no root privileges.
# Usage: root-disk-invariants.sh <disk> ta
#        root-disk-invariants.sh <disk> worker <kernel-release>
set -euo pipefail

hash_partition_bytes=4096
root_hash_hex_chars=64
disk='' role='' kernel_release='' work=''

# Encodes the message as a GitHub workflow command value, so disk text stays on one line.
fail() {
  local msg=$*
  msg=${msg//%/%25}
  msg=${msg//$'\r'/%0D}
  msg=${msg//$'\n'/%0A}
  echo "::error::$msg" >&2
  exit 1
}

require_tools() {
  local tool
  for tool in sfdisk jq veritysetup fsck.erofs dump.erofs; do
    command -v "$tool" >/dev/null || fail "needs $tool on PATH"
  done
}

is_kernel_release_name() {
  [[ $1 =~ ^[0-9][0-9A-Za-z._+-]*$ ]]
}

parse_args() {
  local usage="usage: $0 <disk> ta | $0 <disk> worker <kernel-release>"
  disk=${1-} role=${2-} kernel_release=${3-}
  case "$role" in
    ta) [ $# -eq 2 ] || fail "$usage" ;;
    worker) [ $# -eq 3 ] || fail "$usage"
      is_kernel_release_name "$kernel_release" \
        || fail "the kernel release must be one directory name that starts with a digit, got: $kernel_release" ;;
    *) fail "$usage" ;;
  esac
  [ -f "$disk" ] || fail "$disk is not a file"
}

table_field() {
  jq -r "[.partitiontable.partitions[] | $1] | join(\" \")" "$work/table.json"
}

check_partitions() {
  local labels numbers
  sfdisk --json "$disk" >"$work/table.json" || fail "$disk has no readable partition table"
  labels=$(table_field .name)
  [ "$labels" = "confai-root-data confai-root-verity confai-root-hash" ] \
    || fail "$disk must hold exactly confai-root-data, confai-root-verity and confai-root-hash in that order, got: ${labels:-none}"
  numbers=$(table_field '.node | capture("(?<n>[0-9]+)$").n')
  [ "$numbers" = "1 2 3" ] || fail "$disk must hold them as partitions 1, 2 and 3, got: $numbers"
}

partition_extent_bytes() {
  jq -r --argjson i "$(($1 - 1))" \
    '.partitiontable | .sectorsize as $s | .partitions[$i] | "\(.start * $s) \(.size * $s)"' "$work/table.json"
}

copy_partition() {
  local number=$1 out=$2 offset_bytes size_bytes
  read -r offset_bytes size_bytes <<<"$(partition_extent_bytes "$number")"
  [[ $offset_bytes =~ ^[0-9]+$ && $size_bytes =~ ^[0-9]+$ ]] \
    || fail "cannot read where partition $number of $disk starts and ends"
  dd if="$disk" of="$out" iflag=skip_bytes,count_bytes bs=1M skip="$offset_bytes" count="$size_bytes" status=none \
    || fail "cannot copy partition $number of $disk"
  [ "$(stat -c %s "$out")" -eq "$size_bytes" ] || fail "partition $number ends past the end of $disk"
}

check_root_hash_partition() {
  local partition=$work/root-hash-partition root_hash
  [ "$(stat -c %s "$partition")" -eq "$hash_partition_bytes" ] \
    || fail "confai-root-hash must be $hash_partition_bytes bytes"
  root_hash=$(head -c "$root_hash_hex_chars" "$partition" | tr -d '\0')
  [[ $root_hash =~ ^[0-9a-f]{64}$ ]] || fail "confai-root-hash must start with 64 lowercase hex characters"
  { printf '%s' "$root_hash"; head -c $((hash_partition_bytes - root_hash_hex_chars)) /dev/zero; } \
    | cmp -s - "$partition" || fail "confai-root-hash must hold only zero bytes after the root hash"
  veritysetup verify "$work/data" "$work/verity" "$root_hash" \
    || fail "confai-root-hash does not hold the verity root hash of confai-root-data and confai-root-verity"
  [ "$(verity_data_bytes)" = "$(stat -c %s "$work/data")" ] \
    || fail "the verity tree must cover all of confai-root-data"
}

verity_data_bytes() {
  veritysetup dump "$work/verity" | awk -F: '
    $1 == "Data blocks" { blocks = $2 + 0 }
    $1 == "Data block size" { block_bytes = $2 + 0 }
    END { print blocks * block_bytes }'
}

# dump.erofs refuses a path with a symlink in a parent directory.
inode_type() {
  dump.erofs --path="/$1" "$work/data" | awk '/^Size:/ { sub(/^Size: [0-9]+ +On-disk size: [0-9]+ +/, ""); print }'
}

inode_owner() {
  dump.erofs --path="/$1" "$work/data" | awk '/^Uid:/ { print $2 ":" $4 }'
}

extract_root() {
  # Keeps every mode bit; a user other than root cannot restore owners.
  fsck.erofs --extract="$work/root" --no-preserve-owner --preserve-perms "$work/data" \
    || fail "confai-root-data is not a readable erofs root"
}

holds_anything_under() {
  local entry
  entry=$(cd "$work/root" && find . -path "./$1/*" -print -quit) || fail "cannot list the extracted root"
  [ -n "$entry" ]
}

check_state_list() {
  [ "$(inode_type "usr/lib/confai/state.d/$1")" = "regular file" ] \
    || fail "the root must hold the regular file usr/lib/confai/state.d/$1"
}

check_no_boot_image() {
  if [ -L "$work/root/boot" ] || [ -L "$work/root/boot/EFI" ] || [ -L "$work/root/boot/EFI/Linux" ]; then
    fail "the root must hold no symlink at boot, boot/EFI or boot/EFI/Linux"
  fi
  if holds_anything_under boot/EFI/Linux; then
    fail "the root must hold nothing under boot/EFI/Linux"
  fi
}

# The worker boot mounts the GPU driver's modules and firmware over these directories.
check_driver_mountpoint() {
  [ "$(inode_type "$1")" = directory ] && [ "$(inode_owner "$1")" = 0:0 ] \
    && [ "$(stat -c %a "$work/root/$1")" = 755 ] \
    || fail "the root must hold $1 as a directory owned by root:root with mode 0755"
  if holds_anything_under "$1"; then
    fail "the root must hold $1 empty"
  fi
}

check_no_kernel_module() {
  local module
  module=$(find "$work/root" \( -name '*.ko' -o -name '*.ko.gz' -o -name '*.ko.xz' -o -name '*.ko.zst' \) \
    -print -quit) || fail "cannot list the extracted root"
  [ -z "$module" ] || fail "the root must hold no kernel module, found: ${module#"$work/root/"}"
}

check_root_contents() {
  check_state_list 00-base.conf
  check_no_boot_image
}

check_worker_contents() {
  check_state_list 60-worker.conf
  check_driver_mountpoint "usr/lib/modules/$kernel_release/extra"
  check_driver_mountpoint usr/lib/firmware/nvidia
  check_no_kernel_module
}

main() {
  require_tools
  parse_args "$@"
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  check_partitions
  copy_partition 1 "$work/data"
  copy_partition 2 "$work/verity"
  copy_partition 3 "$work/root-hash-partition"
  check_root_hash_partition
  extract_root
  check_root_contents
  if [ "$role" = worker ]; then
    check_worker_contents
  fi
  echo "all $role root disk invariants hold for $disk"
}

main "$@"
