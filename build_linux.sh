#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

command -v go >/dev/null
command -v flutter >/dev/null

(
  cd "$ROOT_DIR/ui"
  flutter build linux --release
)

BUNDLE_DIR="$ROOT_DIR/ui/build/linux/x64/release/bundle"
if [[ ! -x "$BUNDLE_DIR/moire" ]]; then
  printf 'Flutter release executable is missing: %s/moire\n' "$BUNDLE_DIR" >&2
  exit 1
fi

(
  cd "$ROOT_DIR"
  CGO_ENABLED=1 go build -trimpath -o "$BUNDLE_DIR/moire-bridge" ./cmd/moire-bridge
)

if [[ ! -x "$BUNDLE_DIR/moire-bridge" ]]; then
  printf 'Cwtch bridge executable is missing: %s/moire-bridge\n' "$BUNDLE_DIR" >&2
  exit 1
fi

printf 'Linux release bundle is ready at %s\n' "$BUNDLE_DIR"
