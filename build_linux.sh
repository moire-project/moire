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
  # The vendored SQLCipher C amalgamation (third-party) triggers
  # -Wdiscarded-qualifiers with recent GCC; keep Go's default flags otherwise.
  CGO_ENABLED=1 CGO_CFLAGS="${CGO_CFLAGS:--O2 -g} -Wno-discarded-qualifiers" \
    go build -trimpath -o "$BUNDLE_DIR/moire-bridge" ./cmd/moire-bridge
)

if [[ ! -x "$BUNDLE_DIR/moire-bridge" ]]; then
  printf 'Cwtch bridge executable is missing: %s/moire-bridge\n' "$BUNDLE_DIR" >&2
  exit 1
fi

# Launcher installed into the bundle. It only adds defaults: a MOIRE_DATA_DIR
# (or any other MOIRE_* variable) already set by the user is passed through
# unchanged, so several instances can be started side by side, e.g.
#   MOIRE_DATA_DIR=./data-test2 ./start-moire.sh
cat >"$BUNDLE_DIR/start-moire.sh" <<'LAUNCHER'
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)"
if [[ -n "${MOIRE_DATA_DIR:-}" ]]; then
  export MOIRE_DATA_DIR
fi
# Prefer X11 (XWayland) when an X display exists: under WSLg's Wayland
# compositor GTK windows can stop receiving frame callbacks, freezing the UI
# until the window is refocused. A GDK_BACKEND set by the user wins.
if [[ -n "${DISPLAY:-}" && -z "${GDK_BACKEND:-}" ]]; then
  export GDK_BACKEND=x11
fi
if [[ -z "${MOIRE_TOR_EXECUTABLE:-}" && -x "$APP_DIR/tor/tor" ]]; then
  export MOIRE_TOR_EXECUTABLE="$APP_DIR/tor/tor"
fi
exec "$APP_DIR/moire" "$@"
LAUNCHER
chmod +x "$BUNDLE_DIR/start-moire.sh"

printf 'Linux release bundle is ready at %s\n' "$BUNDLE_DIR"
