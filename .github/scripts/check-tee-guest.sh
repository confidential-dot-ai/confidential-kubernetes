#!/usr/bin/env bash
# check-tee-guest.sh <tee>: fail unless this machine is a guest of the TEE,
# tdx or sev-snp, by its guest device. Exits 2 for any other name.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 tdx|sev-snp" >&2; exit 2; }
case "$1" in
  tdx) device=/dev/tdx_guest ;;
  sev-snp) device=/dev/sev-guest ;;
  *) echo "::error::tee is $1: it must be tdx or sev-snp" >&2; exit 2 ;;
esac
[ -c "$device" ] || { echo "::error::no $device: this runner is not a $1 guest" >&2; exit 1; }
