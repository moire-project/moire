#!/usr/bin/env bash
# Cross-compiles the MOIRÉ node (moire-node) and bridge (moire-bridge) for
# Raspberry Pi:
#
#   ARMv7  (Pi 2/3/4/Zero 2 W, 32-bit OS)  GOARCH=arm GOARM=7
#   ARM64  (Pi 3/4/5, 64-bit OS)           GOARCH=arm64
#
#   ./packaging/raspberry-pi/build-pi.sh [armv7|arm64|all] [output-dir]
#
# SQLCipher is C (cgo), so a cross C compiler is required:
#   sudo apt install gcc-arm-linux-gnueabihf gcc-aarch64-linux-gnu
# (override with CC_ARMV7 / CC_ARM64). On the Pi itself, run with the
# native compiler: CC_ARM64=gcc ./build-pi.sh arm64
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGET="${1:-all}"
OUTPUT_DIR="${2:-$ROOT_DIR/dist/raspberry-pi}"
CC_ARMV7="${CC_ARMV7:-arm-linux-gnueabihf-gcc}"
CC_ARM64="${CC_ARM64:-aarch64-linux-gnu-gcc}"

command -v go >/dev/null || { printf 'go is not installed\n' >&2; exit 1; }

build() { # name goarch goarm cc
  local name="$1" goarch="$2" goarm="$3" cc="$4" out="$OUTPUT_DIR/$1"
  if ! command -v "$cc" >/dev/null; then
    printf 'build-pi: C cross compiler %s not found (needed for SQLCipher).\n' "$cc" >&2
    printf '          sudo apt install gcc-arm-linux-gnueabihf gcc-aarch64-linux-gnu\n' >&2
    return 1
  fi
  mkdir -p "$out"
  for command in moire-node moire-bridge; do
    printf 'Building %s for %s...\n' "$command" "$name"
    (
      cd "$ROOT_DIR"
      # The vendored SQLCipher amalgamation triggers -Wdiscarded-qualifiers.
      env CGO_ENABLED=1 GOOS=linux GOARCH="$goarch" ${goarm:+GOARM=$goarm} CC="$cc" \
        CGO_CFLAGS="${CGO_CFLAGS:--O2 -g} -Wno-discarded-qualifiers" \
        go build -trimpath -ldflags='-s -w' -o "$out/$command" "./cmd/$command"
    )
  done
  # Everything the installer needs, next to the binaries.
  local files="$ROOT_DIR/packaging/raspberry-pi"
  install -m 0644 "$files/moire-node.service" "$files/moire-node.conf" "$files/torrc-moire.conf" \
    "$files/README.md" "$out/"
  install -m 0755 "$files/firewall-tor-only.sh" "$files/install-node.sh" "$files/moire-node-ctl" "$out/"
  printf '%s\n' "$name" >"$out/ARCH"
  if command -v file >/dev/null; then
    file "$out/moire-node" "$out/moire-bridge"
  fi
  (cd "$out" && sha256sum moire-node moire-bridge >SHA256SUMS)
  printf 'Done: %s\n' "$out"
}

case "$TARGET" in
  armv7) build armv7 arm 7 "$CC_ARMV7" ;;
  arm64) build arm64 arm64 "" "$CC_ARM64" ;;
  all)
    status=0
    build armv7 arm 7 "$CC_ARMV7" || status=1
    build arm64 arm64 "" "$CC_ARM64" || status=1
    exit "$status"
    ;;
  *)
    printf 'usage: %s [armv7|arm64|all] [output-dir]\n' "$0" >&2
    exit 2
    ;;
esac
