#!/usr/bin/env bash
# Live test of a MOIRÉ Tails package against the real Tails userland.
#
#   tests/tails-replica/run.sh TAILS_IMG PACKAGE_DIR [WORK_DIR]
#
# TAILS_IMG    an official Tails USB image (tails-amd64-*.img)
# PACKAGE_DIR  a built MOIRÉ package (needs app/moire-bridge and
#              setup-tails-onion-grater.sh)
# WORK_DIR     scratch space (default ~/moire-tails-replica), ~6 GB
#
# The root filesystem of the image is extracted once and run, rootless, in
# its own user, network, mount and PID namespaces with Tails' own binaries
# and configuration: tor + /etc/tor/torrc (ControlPort 9052, SocksPort 9050),
# /usr/local/lib/onion-grater on port 951 with /etc/onion-grater.d, the ferm
# firewall from /etc/ferm/ferm.conf, Python/stem/psutil/PyYAML, glibc. The
# namespace reaches the Internet through pasta (no port forwarding).
# moire-bridge runs as `amnesia` (uid 1000); onion-grater and tor run as on
# Tails (root / debian-tor). See README.md for what differs from a booted
# Tails.
#
# Requires: unshare (util-linux), newuidmap/newgidmap (uidmap) with a
# subordinate ID range for this user, pasta (passt), unsquashfs, mtools.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  sed -n '2,12p' "$0" >&2
  exit 2
fi
IMG="$(readlink -f -- "$1")"
PACKAGE="$(readlink -f -- "$2")"
WORK="$(mkdir -p -- "${3:-$HOME/moire-tails-replica}" && cd -- "${3:-$HOME/moire-tails-replica}" && pwd)"
HERE="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)"
ROOT="$WORK/rootfs"
LOGS="$WORK/logs/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p -- "$LOGS"

for tool in unshare newuidmap pasta unsquashfs mcopy; do
  command -v "$tool" >/dev/null || { printf 'Missing tool: %s\n' "$tool" >&2; exit 1; }
done
[[ -x "$PACKAGE/app/moire-bridge" ]] || { printf 'No app/moire-bridge in %s\n' "$PACKAGE" >&2; exit 1; }
[[ -x "$PACKAGE/setup-tails-onion-grater.sh" ]] || { printf 'No setup script in %s\n' "$PACKAGE" >&2; exit 1; }

if [[ ! -x "$ROOT/usr/local/lib/onion-grater" ]]; then
  printf '[replica] extracting %s\n' "$IMG"
  # Partition 1 (FAT, starts at sector 2048) holds live/filesystem.squashfs.
  MTOOLS_SKIP_CHECK=1 mcopy -n -i "$IMG@@1048576" ::/live/filesystem.squashfs "$WORK/filesystem.squashfs"
  rm -rf -- "$ROOT"
  # Extract as namespace root so that file owners (root, debian-tor, ...)
  # are preserved through the subordinate ID range.
  unshare --map-auto --map-root-user unsquashfs -no-xattrs -q -d "$ROOT" "$WORK/filesystem.squashfs" \
    2>&1 | grep -v 'create_inode: failed to create character device' || true
  rm -f -- "$WORK/filesystem.squashfs"
  [[ -x "$ROOT/usr/local/lib/onion-grater" ]] || { printf 'Extraction failed\n' >&2; exit 1; }
fi
grep -E '^(VERSION|TAILS_GIT_COMMIT)=' "$ROOT/etc/os-release" | tee "$LOGS/tails-version.txt"

printf '[replica] logs: %s\n' "$LOGS"
unshare --map-auto --map-root-user --net --mount --pid --fork --kill-child \
  bash "$HERE/inner.sh" "$ROOT" "$PACKAGE" "$HERE" "$LOGS" &
UNSHARE_PID=$!
CHILD=""
own_netns="$(readlink /proc/self/ns/net)"
for _ in $(seq 1 100); do
  candidate="$(pgrep -P "$UNSHARE_PID" | head -1 || true)"
  # The child must already be inside the new network namespace.
  if [[ -n "$candidate" ]] && netns="$(readlink "/proc/$candidate/ns/net" 2>/dev/null)" \
     && [[ "$netns" != "$own_netns" ]]; then
    CHILD="$candidate"
    break
  fi
  sleep 0.1
done
[[ -n "$CHILD" ]] || { printf 'Namespace did not start\n' >&2; exit 1; }
# Network for the namespace: no port forwarding in either direction, so the
# host's own services (e.g. a host Tor on 9050) are invisible inside.
pasta --config-net --quiet -t none -u none -T none -U none "$CHILD"
status=0
wait "$UNSHARE_PID" || status=$?
printf '[replica] finished with status %d; logs in %s\n' "$status" "$LOGS"
exit "$status"
