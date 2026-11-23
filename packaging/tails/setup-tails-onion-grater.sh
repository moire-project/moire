#!/usr/bin/env bash
# Allow MOIRÉ to use Tails' own Tor (run once per Tails session, as root):
#
#     sudo ./setup-tails-onion-grater.sh
#
# On Tails, applications reach Tor's control port only through onion-grater,
# which forwards nothing but the commands an application profile allows.
# MOIRÉ needs to create and remove its own onion services (ADD_ONION /
# DEL_ONION) and to read Tor's bootstrap status and SOCKS address. This
# script installs exactly that profile for this copy of moire-bridge, and
# lets Tor reach MOIRÉ's local onion-service ports (15000-15377 on
# 127.0.0.1). Both changes live in RAM and disappear at shutdown.
#
# Options:
#   --no-firewall   only install the onion-grater profile
#   --force         run even if this does not look like Tails
#   --remove        remove the profile and the firewall rules
set -euo pipefail

PROFILE=/etc/onion-grater.d/moire.yml
PORTS=15000:15377
firewall=1
force=0
remove=0
for argument in "$@"; do
  case "$argument" in
    --no-firewall) firewall=0 ;;
    --force) force=1 ;;
    --remove) remove=1 ;;
    *) printf 'Unknown option: %s\n' "$argument" >&2; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  printf 'Run this script as root:  sudo %s\n' "$0" >&2
  printf '(Set an administration password in the Tails Welcome Screen first.)\n' >&2
  exit 1
fi
if [[ "$force" -ne 1 ]] && ! grep -qiE '^(ID|NAME|TAILS_PRODUCT_NAME)="?tails' /etc/os-release 2>/dev/null \
  && [[ ! -e /usr/local/lib/tails-shell-library && ! -e /usr/local/bin/tails-shell-library ]]; then
  printf 'This does not look like Tails OS (use --force to continue anyway).\n' >&2
  exit 1
fi

rules=(
  "OUTPUT -o lo -p tcp -d 127.0.0.1 --dport $PORTS -m owner --uid-owner debian-tor -j ACCEPT"
  "INPUT -i lo -p tcp -d 127.0.0.1 --dport $PORTS -j ACCEPT"
)

restart_onion_grater() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl restart onion-grater.service
  fi
}

if [[ "$remove" -eq 1 ]]; then
  rm -f -- "$PROFILE"
  for rule in "${rules[@]}"; do
    # shellcheck disable=SC2086
    while iptables -C $rule 2>/dev/null; do iptables -D $rule; done
  done
  restart_onion_grater
  printf 'MOIRÉ onion-grater profile and firewall rules removed.\n'
  exit 0
fi

PACKAGE_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)"
BRIDGE="$(readlink -f -- "$PACKAGE_DIR/app/moire-bridge")"
if [[ ! -x "$BRIDGE" ]]; then
  printf 'moire-bridge not found next to this script: %s\n' "$BRIDGE" >&2
  exit 1
fi
case "$BRIDGE" in
  *\'*|*$'\n'*) printf 'Unsupported characters in path: %s\n' "$BRIDGE" >&2; exit 1 ;;
esac
CLIENT_USER="${SUDO_USER:-}"
if [[ -z "$CLIENT_USER" && -n "${PKEXEC_UID:-}" ]]; then
  CLIENT_USER="$(id -nu "$PKEXEC_UID" 2>/dev/null || true)"
fi
CLIENT_USER="${CLIENT_USER:-amnesia}"
if [[ ! "$CLIENT_USER" =~ ^[a-z_][a-z0-9_-]*$ ]]; then
  CLIENT_USER=amnesia
fi

mkdir -p /etc/onion-grater.d
temporary="$(mktemp /etc/onion-grater.d/.moire.yml.XXXXXX)"
trap 'rm -f -- "$temporary"' EXIT
cat >"$temporary" <<PROFILE_EOF
---
# MOIRÉ — written by setup-tails-onion-grater.sh. Only this moire-bridge
# executable, run by $CLIENT_USER, may use these commands.
- exe-paths:
    - '$BRIDGE'
  users:
    - '$CLIENT_USER'
  commands:
    GETINFO:
      - 'status/bootstrap-phase'
      - 'network-liveness'
      - 'version'
      - pattern: 'net/listeners/socks'
        response:
          - pattern: '250-net/listeners/socks=.*'
            replacement: '250-net/listeners/socks="127.0.0.1:9050"'
    GETCONF:
      - 'DisableNetwork'
    ADD_ONION:
      - 'ED25519-V3:\S+ Flags=DiscardPK,Detach Port=9878,127\.0\.0\.1:\d+'
    DEL_ONION:
      - '[a-z2-7]{56}'
PROFILE_EOF
chmod 0644 "$temporary"
mv -f -- "$temporary" "$PROFILE"
trap - EXIT
restart_onion_grater

if [[ "$firewall" -eq 1 ]]; then
  for rule in "${rules[@]}"; do
    # shellcheck disable=SC2086
    iptables -C $rule 2>/dev/null || iptables -I $rule
  done
fi

printf 'MOIRÉ may now use Tails'"'"' Tor (profile %s, bridge %s).\n' "$PROFILE" "$BRIDGE"
printf 'Start MOIRÉ normally; this setting lasts until shutdown.\n'
