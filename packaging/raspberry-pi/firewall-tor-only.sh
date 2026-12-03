#!/usr/bin/env bash
# Tor-only firewall for the MOIRÉ node (iptables + ip6tables).
#
#   sudo SSH_ALLOW_CIDR=192.168.1.0/24 ./firewall-tor-only.sh apply
#   sudo ./firewall-tor-only.sh status
#   sudo ./firewall-tor-only.sh remove      # restores the saved rules
#
# Outgoing: only the Tor daemon (user debian-tor) may open connections to the
# network. Every other process, MOIRÉ included, can reach Tor on loopback only.
# Optional, off by default: DHCP (ALLOW_DHCP=1) and NTP for systemd-timesyncd
# (ALLOW_NTP=1) — both leave Tor; read README.md before enabling them.
# Incoming: loopback, replies to our own connections, and SSH from
# SSH_ALLOW_CIDR only ("none" disables SSH). IPv6: loopback only.
#
# Rules are kept in their own chains (MOIRE-IN, MOIRE-OUT) and the previous
# rule sets are saved to /var/lib/moire-firewall/ for "remove".
set -euo pipefail

TOR_USER="${TOR_USER:-debian-tor}"
TIMESYNC_USER="${TIMESYNC_USER:-systemd-timesync}"
SSH_PORT="${SSH_PORT:-22}"
ALLOW_DHCP="${ALLOW_DHCP:-0}"
ALLOW_NTP="${ALLOW_NTP:-0}"
STATE_DIR=/var/lib/moire-firewall

die() { printf 'firewall-tor-only: %s\n' "$*" >&2; exit 1; }

require_root() { [[ $EUID -eq 0 ]] || die "run as root (sudo)"; }

require_tools() {
  command -v iptables >/dev/null || die "iptables is not installed (apt install iptables)"
  command -v ip6tables >/dev/null || die "ip6tables is not installed"
  id -u "$TOR_USER" >/dev/null 2>&1 || die "user $TOR_USER does not exist (is Tor installed? apt install tor)"
}

check_ssh_setting() {
  if [[ -z "${SSH_ALLOW_CIDR:-}" ]]; then
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
      die "you are connected over SSH: set SSH_ALLOW_CIDR (e.g. 192.168.1.0/24) or SSH_ALLOW_CIDR=none, or you will be locked out"
    fi
    SSH_ALLOW_CIDR=none
  fi
  if [[ "$SSH_ALLOW_CIDR" != none && ! "$SSH_ALLOW_CIDR" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]]; then
    die "SSH_ALLOW_CIDR must be an IPv4 address/prefix or 'none'"
  fi
}

save_previous() {
  mkdir -p -m 0700 "$STATE_DIR"
  if [[ ! -f "$STATE_DIR/iptables.before" ]]; then
    iptables-save >"$STATE_DIR/iptables.before"
    ip6tables-save >"$STATE_DIR/ip6tables.before"
  fi
}

reset_chain() { # table-tool chain
  "$1" -N "$2" 2>/dev/null || "$1" -F "$2"
}

apply_v4() {
  reset_chain iptables MOIRE-OUT
  reset_chain iptables MOIRE-IN

  # Outgoing.
  iptables -A MOIRE-OUT -o lo -j ACCEPT
  iptables -A MOIRE-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A MOIRE-OUT -m owner --uid-owner "$TOR_USER" -m conntrack --ctstate NEW -j ACCEPT
  if [[ "$ALLOW_DHCP" == 1 ]]; then
    iptables -A MOIRE-OUT -p udp --sport 68 --dport 67 -j ACCEPT
  fi
  if [[ "$ALLOW_NTP" == 1 ]]; then
    iptables -A MOIRE-OUT -p udp --dport 123 -m owner --uid-owner "$TIMESYNC_USER" -j ACCEPT
  fi
  iptables -A MOIRE-OUT -j REJECT --reject-with icmp-admin-prohibited

  # Incoming.
  iptables -A MOIRE-IN -i lo -j ACCEPT
  iptables -A MOIRE-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A MOIRE-IN -m conntrack --ctstate INVALID -j DROP
  if [[ "$SSH_ALLOW_CIDR" != none ]]; then
    iptables -A MOIRE-IN -p tcp -s "$SSH_ALLOW_CIDR" --dport "$SSH_PORT" -m conntrack --ctstate NEW -j ACCEPT
  fi
  if [[ "$ALLOW_DHCP" == 1 ]]; then
    iptables -A MOIRE-IN -p udp --sport 67 --dport 68 -j ACCEPT
  fi
  iptables -A MOIRE-IN -j DROP

  # Hook the chains first, exactly once.
  iptables -C OUTPUT -j MOIRE-OUT 2>/dev/null || iptables -I OUTPUT 1 -j MOIRE-OUT
  iptables -C INPUT -j MOIRE-IN 2>/dev/null || iptables -I INPUT 1 -j MOIRE-IN
  # The node never routes traffic for anybody.
  iptables -P FORWARD DROP
}

apply_v6() {
  reset_chain ip6tables MOIRE-OUT
  reset_chain ip6tables MOIRE-IN
  ip6tables -A MOIRE-OUT -o lo -j ACCEPT
  ip6tables -A MOIRE-OUT -j REJECT --reject-with icmp6-adm-prohibited
  ip6tables -A MOIRE-IN -i lo -j ACCEPT
  ip6tables -A MOIRE-IN -j DROP
  ip6tables -C OUTPUT -j MOIRE-OUT 2>/dev/null || ip6tables -I OUTPUT 1 -j MOIRE-OUT
  ip6tables -C INPUT -j MOIRE-IN 2>/dev/null || ip6tables -I INPUT 1 -j MOIRE-IN
  ip6tables -P FORWARD DROP
}

remove_rules() {
  if [[ -f "$STATE_DIR/iptables.before" ]]; then
    iptables-restore <"$STATE_DIR/iptables.before"
    ip6tables-restore <"$STATE_DIR/ip6tables.before"
    rm -f "$STATE_DIR/iptables.before" "$STATE_DIR/ip6tables.before"
    return
  fi
  for tool in iptables ip6tables; do
    "$tool" -D OUTPUT -j MOIRE-OUT 2>/dev/null || true
    "$tool" -D INPUT -j MOIRE-IN 2>/dev/null || true
    "$tool" -F MOIRE-OUT 2>/dev/null || true
    "$tool" -F MOIRE-IN 2>/dev/null || true
    "$tool" -X MOIRE-OUT 2>/dev/null || true
    "$tool" -X MOIRE-IN 2>/dev/null || true
  done
}

persist_hint() {
  if command -v netfilter-persistent >/dev/null; then
    printf 'To keep these rules after a reboot: sudo netfilter-persistent save\n'
  else
    printf 'To keep these rules after a reboot: sudo apt install iptables-persistent && sudo netfilter-persistent save\n'
  fi
}

case "${1:-}" in
  apply)
    require_root
    require_tools
    check_ssh_setting
    save_previous
    apply_v4
    apply_v6
    printf 'Tor-only firewall active (SSH from: %s, DHCP: %s, NTP: %s).\n' "$SSH_ALLOW_CIDR" "$ALLOW_DHCP" "$ALLOW_NTP"
    persist_hint
    ;;
  remove)
    require_root
    remove_rules
    printf 'Tor-only firewall removed.\n'
    ;;
  status)
    require_root
    iptables -S MOIRE-OUT 2>/dev/null && iptables -S MOIRE-IN || printf 'IPv4: not active\n'
    ip6tables -S MOIRE-OUT 2>/dev/null && ip6tables -S MOIRE-IN || printf 'IPv6: not active\n'
    ;;
  *)
    printf 'usage: %s apply|remove|status\n' "$0" >&2
    exit 2
    ;;
esac
