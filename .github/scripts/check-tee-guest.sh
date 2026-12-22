#!/usr/bin/env bash
# check-tee-guest.sh <tee>: fail unless this machine is a guest of the TEE,
# tdx or sev-snp, by its guest device; any takes either. Exits 2 for any
# other name. TEE_GUEST_DEV is where the devices are, for the test: /dev.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 tdx|sev-snp|any" >&2; exit 2; }
dev=${TEE_GUEST_DEV:-/dev}
case "$1" in
  tdx) devices=("$dev/tdx_guest") ;;
  sev-snp) devices=("$dev/sev-guest") ;;
  any) devices=("$dev/tdx_guest" "$dev/sev-guest") ;;
  *) echo "::error::tee is $1: it must be tdx, sev-snp or any" >&2; exit 2 ;;
esac
for device in "${devices[@]}"; do
  if [ -c "$device" ]; then
    echo "guest device: $device"
    exit 0
  fi
done
echo "::error::no ${devices[*]}: this runner is not a $1 guest" >&2
exit 1
