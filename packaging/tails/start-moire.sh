#!/usr/bin/env bash
# MOIRÉ launcher for the portable Tails/Linux package.
#
# - Creates one-click shortcuts (Apps menu and Desktop) pointing here; set
#   MOIRE_NO_SHORTCUTS=1 to skip.
# - On Tails, MOIRÉ uses the system Tor through onion-grater and never starts
#   its own Tor. If MOIRÉ is not allowed in onion-grater yet, the setup helper
#   is offered (administration password required).
# - Values already exported by the user (MOIRE_DATA_DIR, MOIRE_TOR_*) win.
# - Storage: --persistent (default) keeps profiles in moire-data/ beside this
#   script (on Tails: keep the folder in ~/Persistent); --ram-only keeps them
#   in a RAM file system for this session only (MOIRE_STORAGE=ram|persistent
#   does the same).
set -euo pipefail

PACKAGE_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)"

STORAGE="${MOIRE_STORAGE:-persistent}"
APP_ARGS=()
for argument in "$@"; do
  case "$argument" in
    --ram-only) STORAGE=ram ;;
    --persistent) STORAGE=persistent ;;
    *) APP_ARGS+=("$argument") ;;
  esac
done

# RAM-only: a directory on a tmpfs, private to this user, gone at shutdown.
use_ram_storage() {
  local base="${XDG_RUNTIME_DIR:-}"
  if [[ -z "$base" || ! -d "$base" ]]; then
    base=/dev/shm
  fi
  if [[ "$(stat -f -c %T -- "$base" 2>/dev/null)" != tmpfs ]]; then
    printf 'RAM-only mode needs a tmpfs (%s is not one); not starting.\n' "$base" >&2
    exit 1
  fi
  MOIRE_DATA_DIR="$base/moire-ram-data"
  mkdir -p -m 0700 -- "$MOIRE_DATA_DIR"
  export MOIRE_DATA_DIR
  printf 'MOIRÉ RAM-only mode: profiles live in %s and vanish at shutdown.\n' "$MOIRE_DATA_DIR" >&2
}

is_tails() {
  grep -qiE '^(ID|NAME|TAILS_PRODUCT_NAME)="?tails' /etc/os-release 2>/dev/null ||
    [[ -e /usr/local/bin/tails-shell-library || -e /usr/local/lib/tails-shell-library ]]
}

desktop_entry() {
  # Exec and Icon are quoted for paths with spaces (Desktop Entry spec).
  cat <<DESKTOP_EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=MOIRÉ
GenericName=Private messaging
Comment=Private messaging over Tor
Exec="$PACKAGE_DIR/start-moire.sh"
Icon=$PACKAGE_DIR/moire.svg
Terminal=false
Categories=Network;InstantMessaging;
StartupNotify=true
StartupWMClass=moire
Actions=ram-only;

[Desktop Action ram-only]
Name=MOIRÉ (RAM-only session)
Exec="$PACKAGE_DIR/start-moire.sh" --ram-only
DESKTOP_EOF
}

install_shortcut() {
  local target="$1" content="$2"
  mkdir -p -- "$(dirname -- "$target")"
  if [[ ! -f "$target" ]] || [[ "$(cat -- "$target")" != "$content" ]]; then
    printf '%s\n' "$content" >"$target.tmp.$$"
    chmod 0755 "$target.tmp.$$"
    mv -f -- "$target.tmp.$$" "$target"
  fi
  chmod 0755 "$target"
  # GNOME only launches desktop files marked as trusted.
  if command -v gio >/dev/null 2>&1; then
    gio set "$target" metadata::trusted true 2>/dev/null || true
  fi
}

create_shortcuts() {
  local content desktop_dir
  content="$(desktop_entry)"
  install_shortcut "${XDG_DATA_HOME:-$HOME/.local/share}/applications/moire.desktop" "$content"
  desktop_dir="$HOME/Desktop"
  if command -v xdg-user-dir >/dev/null 2>&1; then
    desktop_dir="$(xdg-user-dir DESKTOP 2>/dev/null || printf '%s' "$HOME/Desktop")"
  fi
  if [[ "$desktop_dir" != "$HOME" ]]; then
    install_shortcut "$desktop_dir/MOIRE.desktop" "$content"
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${XDG_DATA_HOME:-$HOME/.local/share}/applications" 2>/dev/null || true
  fi
}

if [[ "${MOIRE_NO_SHORTCUTS:-0}" != 1 ]]; then
  create_shortcuts || printf 'Could not create the MOIRÉ shortcuts.\n' >&2
fi

if is_tails; then
  export MOIRE_TOR_MODE="${MOIRE_TOR_MODE:-system}"
  bridge="$(readlink -f -- "$PACKAGE_DIR/app/moire-bridge")"
  if ! grep -qsF -- "'$bridge'" /etc/onion-grater.d/moire.yml; then
    printf 'MOIRÉ is not yet allowed to use Tails'"'"' Tor (onion-grater).\n' >&2
    if command -v pkexec >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
      pkexec "$PACKAGE_DIR/setup-tails-onion-grater.sh" ||
        printf 'Run in a Terminal:  sudo %s/setup-tails-onion-grater.sh\n' "$PACKAGE_DIR" >&2
    else
      printf 'Run in a Terminal:  sudo %s/setup-tails-onion-grater.sh\n' "$PACKAGE_DIR" >&2
    fi
  fi
else
  export MOIRE_TOR_EXECUTABLE="${MOIRE_TOR_EXECUTABLE:-$PACKAGE_DIR/tor/tor}"
  export MOIRE_TOR_SOCKS5_PROXY="${MOIRE_TOR_SOCKS5_PROXY:-127.0.0.1:9050}"
  export PATH="$PACKAGE_DIR/tor:$PATH"
fi
case "$STORAGE" in
  ram) use_ram_storage ;;
  persistent)
    if is_tails && [[ -z "${MOIRE_DATA_DIR:-}" && "$PACKAGE_DIR" != "$HOME/Persistent"* ]]; then
      printf 'Note: this folder is not in ~/Persistent, so MOIRÉ data is erased at shutdown.\n' >&2
    fi
    ;;
  *) printf 'MOIRE_STORAGE must be "ram" or "persistent".\n' >&2; exit 2 ;;
esac
if [[ -n "${MOIRE_DATA_DIR:-}" ]]; then
  export MOIRE_DATA_DIR
fi
export LD_LIBRARY_PATH="$PACKAGE_DIR/lib:$PACKAGE_DIR/app${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "$PACKAGE_DIR/app/moire" "${APP_ARGS[@]}"
