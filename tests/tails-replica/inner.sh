#!/usr/bin/env bash
# Runs as root of the replica's namespaces: prepares the mounts and enters
# the Tails root filesystem. Called by run.sh.
set -euo pipefail
ROOT="$1" PACKAGE="$2" HERE="$3" LOGS="$4"
export PATH="/usr/sbin:/sbin:$PATH"

for _ in $(seq 1 100); do ip route | grep -q '^default' && break; sleep 0.1; done
ip route | grep -q '^default' || { echo 'no network from pasta' >&2; exit 1; }

mount --make-rprivate /
mount --bind "$ROOT" "$ROOT"
mount -t proc proc "$ROOT/proc"
mount -t sysfs sysfs "$ROOT/sys" 2>/dev/null || true
# Tails is amnesic: these start empty on every boot (Tor's state included).
for dir in run tmp home dev var/lib/tor; do mount -t tmpfs -o mode=0755 tmpfs "$ROOT/$dir"; done
chmod 1777 "$ROOT/tmp"
for node in null zero urandom random full tty; do
  touch "$ROOT/dev/$node"
  mount --bind "/dev/$node" "$ROOT/dev/$node"
done
mkdir -p "$ROOT/dev/shm" "$ROOT/dev/pts"
mount -t tmpfs -o mode=1777 tmpfs "$ROOT/dev/shm"

# The harness and its log directory.
mkdir -p "$ROOT/run/replica/logs" "$ROOT/run/replica/harness"
mount --bind "$LOGS" "$ROOT/run/replica/logs"
cp -a "$HERE/." "$ROOT/run/replica/harness/"

# amnesia's home, as live-config creates it at boot, with the package in
# Persistent Storage (copied: the namespace sees its own files).
mkdir -p "$ROOT/home/amnesia/Persistent"
cp -a "$PACKAGE" "$ROOT/home/amnesia/Persistent/moire-tails"

# Make the Tails tree the real root of this mount namespace (pivot_root, not
# chroot): the kernel resolves /proc/PID/exe relative to the namespace root,
# and onion-grater (in its own ProtectHome namespace) must see the bridge as
# /home/amnesia/..., exactly as on a booted Tails.
cd "$ROOT"
./usr/sbin/pivot_root . mnt   # Tails' own util-linux binary
exec chroot . /bin/bash -c 'umount -l /mnt && exec /bin/bash /run/replica/harness/stage2.sh'
