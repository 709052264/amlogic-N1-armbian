#!/usr/bin/env bash
# Usage: sudo ./audit-image.sh <official.img> <repacked.img> [report_dir]
# Mounts both images READ-ONLY, runs audit_rootfs.py, unmounts. Nothing in the images is executed.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root (needs losetup/mount)."; exit 1; }
off_img="$1"; new_img="$2"; out="${3:-audit-report}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"; mkdir -p "$work"/{off,new_root,new_boot} "$out"
loop_off=""; loop_new=""
cleanup() {
  umount "$work/off" "$work/new_root" "$work/new_boot" 2>/dev/null || true
  [[ -n "$loop_off" ]] && losetup -d "$loop_off" 2>/dev/null || true
  [[ -n "$loop_new" ]] && losetup -d "$loop_new" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
ro_mount() { mount -o ro "$1" "$2" 2>/dev/null || mount -o ro,noload "$1" "$2"; }

loop_off="$(losetup -rP -f --show "$off_img")"
loop_new="$(losetup -rP -f --show "$new_img")"
# same rule as rebuild: rootfs is partition 2 if it exists, otherwise partition 1
[[ -b "${loop_off}p2" ]] && off_dev="${loop_off}p2" || off_dev="${loop_off}p1"
ro_mount "$off_dev"        "$work/off"
ro_mount "${loop_new}p2"   "$work/new_root"   # ROOTFS
ro_mount "${loop_new}p1"   "$work/new_boot"   # BOOT (FAT32)
python3 "$here/audit_rootfs.py" --official "$work/off" --new "$work/new_root" --new-boot "$work/new_boot" --out "$out"
echo "Report: $out/report.md"
