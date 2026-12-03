#!/usr/bin/env bash
# MOIRÉ launcher for standard Linux desktops (Ubuntu, Debian, Mint, ...).
#
# Uses the system Tor daemon: control port 127.0.0.1:9051 first, Tails'
# onion-grater port 127.0.0.1:951 as fallback. If neither answers, it falls
# back to the Tor bundled in this package (tor/tor), if present.
#
#   ./start-moire-linux.sh               # data in moire-data/ beside the app
#   ./start-moire-linux.sh --ram-only    # data on a tmpfs, gone at logout/reboot
#
# Values already exported by the user (MOIRE_DATA_DIR, MOIRE_TOR_*) win.
# On Tails this simply hands over to start-moire.sh.
#
# System Tor setup (once, as root), in /etc/tor/torrc:
#   ControlPort 127.0.0.1:9051
#   CookieAuthentication 1
#   CookieAuthFileGroupReadable 1
# then:  sudo usermod -aG debian-tor "$USER"  (log out and in)
#        sudo systemctl restart tor
set -euo pipefail

PACKAGE_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)"

is_tails() {
  grep -qiE '^(ID|NAME|TAILS_PRODUCT_NAME)="?tails' /etc/os-release 2>/dev/null ||
    [[ -e /usr/local/bin/tails-shell-library || -e /usr/local/lib/tails-shell-library ]]
}
if is_tails; then
  exec "$PACKAGE_DIR/start-moire.sh" "$@"
fi

STORAGE="${MOIRE_STORAGE:-persistent}"
APP_ARGS=()
for argument in "$@"; do
  case "$argument" in
    --ram-only) STORAGE=ram ;;
    --persistent) STORAGE=persistent ;;
    *) APP_ARGS+=("$argument") ;;
  esac
done

port_open() { # port
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

CONTROL_PORTS=(9051 951)
if [[ -n "${MOIRE_TOR_CONTROL_ADDR:-}${MOIRE_TOR_CONTROL_PORT:-}" ]]; then
  # The user chose the control port: system mode, exactly that.
  export MOIRE_TOR_MODE=system
else
  reachable=()
  for port in "${CONTROL_PORTS[@]}"; do
    if port_open "$port"; then
      reachable+=("127.0.0.1:$port")
    fi
  done
  if ((${#reachable[@]} > 0)); then
    export MOIRE_TOR_MODE=system
    # Both, in order: MOIRÉ connects to the first one that accepts a
    # connection (an authentication failure on 9051 is reported, not skipped).
    export MOIRE_TOR_CONTROL_ADDR="127.0.0.1:9051,127.0.0.1:951"
    printf 'MOIRÉ uses the system Tor (control port %s).\n' "${reachable[0]}" >&2
    cookie=/run/tor/control.authcookie
    if [[ "${reachable[0]}" == 127.0.0.1:9051 && -e "$cookie" && ! -r "$cookie" ]]; then
      printf 'Warning: %s is not readable by %s; run: sudo usermod -aG debian-tor %s (then log out and in).\n' \
        "$cookie" "$USER" "$USER" >&2
    fi
  elif [[ -x "$PACKAGE_DIR/tor/tor" ]]; then
    printf 'No system Tor control port on 9051 or 951: using the Tor bundled with MOIRÉ.\n' >&2
    export MOIRE_TOR_EXECUTABLE="${MOIRE_TOR_EXECUTABLE:-$PACKAGE_DIR/tor/tor}"
    export PATH="$PACKAGE_DIR/tor:$PATH"
    if port_open 9050; then
      export MOIRE_TOR_SOCKS5_PROXY="${MOIRE_TOR_SOCKS5_PROXY:-127.0.0.1:9050}"
    fi
  else
    printf 'No Tor control port on 127.0.0.1:9051 or 127.0.0.1:951, and no bundled Tor.\n' >&2
    printf 'Install Tor (sudo apt install tor) and enable its control port: see the top of %s.\n' "$0" >&2
    exit 1
  fi
fi

case "$STORAGE" in
  ram)
    base="${XDG_RUNTIME_DIR:-/dev/shm}"
    [[ -d "$base" ]] || base=/dev/shm
    if [[ "$(stat -f -c %T -- "$base" 2>/dev/null)" != tmpfs ]]; then
      printf 'RAM-only mode needs a tmpfs (%s is not one); not starting.\n' "$base" >&2
      exit 1
    fi
    export MOIRE_DATA_DIR="$base/moire-ram-data"
    mkdir -p -m 0700 -- "$MOIRE_DATA_DIR"
    printf 'MOIRÉ RAM-only mode: profiles live in %s and vanish at logout/reboot.\n' "$MOIRE_DATA_DIR" >&2
    ;;
  persistent) ;;
  *) printf 'MOIRE_STORAGE must be "ram" or "persistent".\n' >&2; exit 2 ;;
esac
if [[ -n "${MOIRE_DATA_DIR:-}" ]]; then
  export MOIRE_DATA_DIR
fi

# XWayland when an X display exists: some Wayland compositors stop sending
# frame callbacks to GTK windows. A GDK_BACKEND set by the user wins.
if [[ -n "${DISPLAY:-}" && -z "${GDK_BACKEND:-}" ]]; then
  export GDK_BACKEND=x11
fi
APP="$PACKAGE_DIR/app/moire"
[[ -x "$APP" ]] || APP="$PACKAGE_DIR/moire" # plain release bundle layout

# Libraries: the system's first, the bundled ones only where needed.
# The libraries in lib/ come from Debian 13 (the base of Tails 7). Loading
# all of them on a newer distribution mixes them with its newer Mesa/EGL and
# the window cannot open; on an older one some system copies may be missing
# or too old. So: ask the dynamic loader (ldd) what the system cannot
# provide, and add only those bundled libraries, through a private directory
# of symbolic links. MOIRE_BUNDLED_LIBS=all restores the old behaviour.
bundled_library_overlay() {
  local overlay="$1" pass output name
  shift
  for pass in 1 2 3 4 5; do
    output="$(LD_LIBRARY_PATH="$overlay:$PACKAGE_DIR/app/lib" ldd "$@" 2>&1 || true)"
    local added=0
    # "libfoo.so.1 => not found", or
    # "/usr/lib/.../libfoo.so.1: version `FOO_2' not found (required by ...)".
    while IFS= read -r name; do
      [[ -n "$name" && -e "$PACKAGE_DIR/lib/$name" && ! -e "$overlay/$name" ]] || continue
      ln -s -- "$PACKAGE_DIR/lib/$name" "$overlay/$name"
      added=1
    done < <(printf '%s\n' "$output" | sed -n -E \
      -e 's/^[[:space:]]*([^[:space:]]+) => not found.*/\1/p' \
      -e "s/^[[:space:]]*[^[:space:]]*\/([^/:]+): version .* not found.*/\1/p" | sort -u)
    ((added)) || break
  done
}
if [[ -d "$PACKAGE_DIR/lib" ]]; then
  if [[ "${MOIRE_BUNDLED_LIBS:-auto}" == all ]]; then
    export LD_LIBRARY_PATH="$PACKAGE_DIR/lib:$PACKAGE_DIR/app/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  else
    # Always a fresh, owner-only directory (never a predictable path another
    # user could prepare); on a tmpfs, so it disappears at logout/reboot.
    overlay_base="${XDG_RUNTIME_DIR:-}"
    [[ -n "$overlay_base" && -d "$overlay_base" && -O "$overlay_base" ]] || overlay_base=/tmp
    # Our own leftovers from earlier launches (symbolic links only).
    find "$overlay_base" -maxdepth 1 -type d -name 'moire-libs.*' -user "$(id -u)" -mmin +1440 \
      -exec rm -rf -- {} + 2>/dev/null || true
    overlay="$(mktemp -d "$overlay_base/moire-libs.XXXXXXXX")"
    targets=("$APP")
    [[ -x "$PACKAGE_DIR/app/moire-bridge" ]] && targets+=("$PACKAGE_DIR/app/moire-bridge")
    [[ -x "$PACKAGE_DIR/tor/tor" ]] && targets+=("$PACKAGE_DIR/tor/tor")
    bundled_library_overlay "$overlay" "${targets[@]}"
    export LD_LIBRARY_PATH="$overlay:$PACKAGE_DIR/app/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    if [[ -n "$(ls -A -- "$overlay")" ]]; then
      printf 'MOIRÉ uses these bundled libraries (missing or too old on this system): %s\n' \
        "$(ls -- "$overlay" | tr '\n' ' ')" >&2
    fi
  fi
fi
exec "$APP" "${APP_ARGS[@]}"
