#!/usr/bin/env bash
# Allow MOIRÉ to use Tails' own Tor (run once per Tails session, as root):
#
#     sudo ./setup-tails-onion-grater.sh
#
# On Tails, applications reach Tor's control port only through onion-grater
# (127.0.0.1:951), which forwards nothing but the commands an application
# profile in /etc/onion-grater.d/ allows. MOIRÉ needs to create and remove its
# own onion services (ADD_ONION / DEL_ONION) and to read Tor's version,
# bootstrap and circuit status and SOCKS address. This script installs
# exactly that profile, for this copy of moire-bridge run by the desktop user.
#
# Profile format (Tails 7.x /usr/local/lib/onion-grater): a YAML list of
# filters; a filter applies to a local client when BOTH its
# `apparmor-profiles` (for an unconfined binary: the executable path) and its
# `users` match. Each command lists regular expressions that must match the
# whole argument string. onion-grater re-reads its profiles for every new
# connection, so no restart is needed (a restart would also cut Tor Browser's
# and Tor Connection's control connections).
#
# The profile lives in RAM and disappears at shutdown. Tails' firewall
# already lets Tor reach MOIRÉ's local onion-service ports (debian-tor may
# open any TCP connection), so no firewall change is made.
#
# Options:
#   --force         run even if this does not look like Tails
#   --remove        remove the profile
#   --print         only print the profile that would be installed
#   --restart       also restart onion-grater.service (not normally needed)
#   --no-firewall   accepted for compatibility; no firewall change is made
set -euo pipefail

PROFILE_DIR="${MOIRE_ONION_GRATER_DIR:-/etc/onion-grater.d}"
PROFILE="$PROFILE_DIR/moire.yml"
force=0
remove=0
print_only=0
restart=0
for argument in "$@"; do
  case "$argument" in
    --no-firewall) ;;
    --force) force=1 ;;
    --remove) remove=1 ;;
    --print) print_only=1 ;;
    --restart) restart=1 ;;
    *) printf 'Unknown option: %s\n' "$argument" >&2; exit 2 ;;
  esac
done

if [[ "$print_only" -ne 1 && "$(id -u)" -ne 0 ]]; then
  printf 'Run this script as root:  sudo %s\n' "$0" >&2
  printf '(Set an administration password in the Tails Welcome Screen first.)\n' >&2
  exit 1
fi
if [[ "$force" -ne 1 && "$print_only" -ne 1 ]] \
  && ! grep -qiE '^(ID|NAME|TAILS_PRODUCT_NAME)="?tails' /etc/os-release 2>/dev/null \
  && [[ ! -e /usr/local/lib/tails-shell-library && ! -e /usr/local/bin/tails-shell-library ]]; then
  printf 'This does not look like Tails OS (use --force to continue anyway).\n' >&2
  exit 1
fi

# Firewall rules inserted by MOIRÉ 3.0 stage 3 (no longer needed): removed
# if a previous version left them in this session.
legacy_rules=(
  "OUTPUT -o lo -p tcp -d 127.0.0.1 --dport 15000:15377 -m owner --uid-owner debian-tor -j ACCEPT"
  "INPUT -i lo -p tcp -d 127.0.0.1 --dport 15000:15377 -j ACCEPT"
)
remove_legacy_rules() {
  command -v iptables >/dev/null 2>&1 || return 0
  for rule in "${legacy_rules[@]}"; do
    # shellcheck disable=SC2086
    while iptables -C $rule 2>/dev/null; do iptables -D $rule || break; done
  done
}

maybe_restart() {
  if [[ "$restart" -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl restart onion-grater.service
  fi
}

if [[ "$remove" -eq 1 ]]; then
  rm -f -- "$PROFILE"
  remove_legacy_rules
  maybe_restart
  printf 'MOIRÉ onion-grater profile removed.\n'
  exit 0
fi

PACKAGE_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)"
BRIDGE="$(readlink -f -- "${MOIRE_BRIDGE_PATH:-$PACKAGE_DIR/app/moire-bridge}")"
if [[ ! -f "$BRIDGE" || ! -x "$BRIDGE" ]]; then
  printf 'moire-bridge not found next to this script: %s\n' "$BRIDGE" >&2
  exit 1
fi
# The path is written into a single-quoted YAML string and compared verbatim
# by onion-grater: refuse anything that could break out of it.
if [[ ! "$BRIDGE" =~ ^/[A-Za-z0-9._+@/\ -]+$ ]]; then
  printf 'Unsupported characters in path (move the MOIRÉ folder): %s\n' "$BRIDGE" >&2
  exit 1
fi
# onion-grater compares /proc/PID/exe, which shows the path the bridge was
# started through. The Persistent Storage folder is a bind mount, so allow
# both of its names.
EXE_PATHS=("$BRIDGE")
for pair in "/home/amnesia/Persistent/:/live/persistence/TailsData_unlocked/Persistent/" \
            "/live/persistence/TailsData_unlocked/Persistent/:/home/amnesia/Persistent/"; do
  from="${pair%%:*}"
  to="${pair#*:}"
  if [[ "$BRIDGE" == "$from"* ]]; then
    EXE_PATHS+=("$to${BRIDGE#"$from"}")
  fi
done

CLIENT_USER="${SUDO_USER:-}"
if [[ -z "$CLIENT_USER" && -n "${PKEXEC_UID:-}" ]]; then
  CLIENT_USER="$(id -nu "$PKEXEC_UID" 2>/dev/null || true)"
fi
if [[ -z "$CLIENT_USER" || "$CLIENT_USER" == root ]]; then
  CLIENT_USER=amnesia
fi
if [[ ! "$CLIENT_USER" =~ ^[a-z_][a-z0-9_-]*$ ]]; then
  CLIENT_USER=amnesia
fi

render_profile() {
  printf -- '---\n'
  printf '# MOIRÉ: written by setup-tails-onion-grater.sh. Only this moire-bridge\n'
  printf '# executable, run by %s, may use these commands.\n' "$CLIENT_USER"
  printf -- '- apparmor-profiles:\n'
  local path
  for path in "${EXE_PATHS[@]}"; do
    printf "    - '%s'\n" "$path"
  done
  cat <<PROFILE_EOF
  users:
    - '$CLIENT_USER'
  commands:
    GETINFO:
      - 'version'
      - 'status/circuit-established'
      - 'status/bootstrap-phase'
      # Cwtch polls this to tell "no network" from "Tor down".
      - 'network-liveness'
      # Only Tails' application SOCKS port is ever reported.
      - pattern: 'net/listeners/socks'
        response:
          - pattern: '250-net/listeners/socks=.*'
            replacement: '250-net/listeners/socks="127.0.0.1:9050"'
    GETCONF:
      # Read only: Cwtch checks that the network is enabled.
      - 'DisableNetwork'
    ADD_ONION:
      # Exactly what Cwtch sends: a v3 key it generated, never kept by Tor
      # (DiscardPK), virtual port 9878 to a local port in 15000-15377.
      - 'ED25519-V3:[A-Za-z0-9+/]+={0,2} Flags=DiscardPK,Detach Port=9878,127\.0\.0\.1:15(?:[0-2][0-9]{2}|3[0-6][0-9]|37[0-7])'
    DEL_ONION:
      - '[a-z2-7]{56}'
PROFILE_EOF
}

if [[ "$print_only" -eq 1 ]]; then
  render_profile
  exit 0
fi

mkdir -p -- "$PROFILE_DIR"
temporary="$(mktemp "$PROFILE_DIR/.moire.yml.XXXXXX")"
trap 'rm -f -- "$temporary"' EXIT
render_profile >"$temporary"

# Validate with the same parser onion-grater uses (PyYAML safe_load) and the
# same regular-expression engine, before the profile can be loaded.
if command -v python3 >/dev/null 2>&1; then
  python3 -I - "$temporary" "$CLIENT_USER" "${EXE_PATHS[@]}" <<'PY_EOF'
import re, sys, yaml
path, user, exes = sys.argv[1], sys.argv[2], sys.argv[3:]
with open(path, "rb") as fh:
    filters = yaml.safe_load(fh.read())
assert isinstance(filters, list) and len(filters) == 1, "profile must be a list with one filter"
f = filters[0]
assert f.get("apparmor-profiles") == exes, "apparmor-profiles mismatch"
assert f.get("users") == [user], "users mismatch"
allowed = {"GETINFO", "GETCONF", "ADD_ONION", "DEL_ONION"}
assert set(f["commands"]) == allowed, "unexpected commands"
for cmd, rules in f["commands"].items():
    for rule in rules:
        rule = {"pattern": rule} if isinstance(rule, str) else rule
        re.compile(rule["pattern"] + "$")
        for response in rule.get("response", []):
            re.compile(response["pattern"] + "$")
assert "confs" not in f and "events" not in f
PY_EOF
fi

chmod 0644 -- "$temporary"
mv -f -- "$temporary" "$PROFILE"
trap - EXIT
remove_legacy_rules
maybe_restart

if command -v systemctl >/dev/null 2>&1 && ! systemctl is-active --quiet onion-grater.service; then
  printf 'Warning: onion-grater.service is not running; starting it.\n' >&2
  systemctl start onion-grater.service || true
fi

printf 'MOIRÉ may now use Tails'"'"' Tor (profile %s, bridge %s, user %s).\n' "$PROFILE" "$BRIDGE" "$CLIENT_USER"
printf 'Start MOIRÉ normally; this setting lasts until shutdown.\n'
