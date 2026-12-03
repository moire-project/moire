#!/usr/bin/env bash
# Native build of the MOIRÉ node on the Raspberry Pi itself (shipped as
# build.sh at the root of moire-raspberry-pi.tar.gz). Uses the vendored Go
# dependencies, so it needs no network: Go (see go.mod) and gcc only.
#
#   ./build.sh            -> dist/raspberry-pi/<armv7|arm64>/
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$ROOT_DIR/packaging/raspberry-pi/build-pi.sh"
[[ -x "$SCRIPT" ]] || { printf 'run build.sh from the root of the MOIRÉ source tree\n' >&2; exit 1; }
command -v gcc >/dev/null || { printf 'gcc is required: sudo apt install gcc\n' >&2; exit 1; }

case "$(getconf LONG_BIT)-$(uname -m)" in
  64-aarch64) target=arm64; export CC_ARM64=gcc ;;
  32-armv7l | 32-aarch64) target=armv7; export CC_ARMV7=gcc ;;
  *)
    printf 'not a Raspberry Pi userland (%s, %s-bit): cross-compile with packaging/raspberry-pi/build-pi.sh instead\n' \
      "$(uname -m)" "$(getconf LONG_BIT)" >&2
    exit 1
    ;;
esac
if [[ -d "$ROOT_DIR/vendor" ]]; then
  export GOFLAGS="${GOFLAGS:+$GOFLAGS }-mod=vendor"
fi
exec "$SCRIPT" "$target"
