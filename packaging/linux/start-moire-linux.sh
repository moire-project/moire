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
if [[ -d "$PACKAGE_DIR/lib" ]]; then
  export LD_LIBRARY_PATH="$PACKAGE_DIR/lib:$PACKAGE_DIR/app${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
APP="$PACKAGE_DIR/app/moire"
[[ -x "$APP" ]] || APP="$PACKAGE_DIR/moire" # plain release bundle layout
exec "$APP" "${APP_ARGS[@]}"
