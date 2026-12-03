#!/usr/bin/env bash
# Installs the MOIRÉ node on a Raspberry Pi (Raspberry Pi OS / Debian), from
# the folder produced by build-pi.sh. Run on the Pi:
#
#   sudo ./install-node.sh
#
# It installs Tor if needed, adds the Tor settings, creates the "moire"
# system user, installs /opt/moire, /etc/moire and the systemd unit, and
# starts the node. It does not apply the firewall: see README.md.
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

[[ $EUID -eq 0 ]] || { printf 'run as root (sudo)\n' >&2; exit 1; }
for file in moire-node moire-node.service moire-node.conf torrc-moire.conf ARCH; do
  [[ -e "$HERE/$file" ]] || { printf 'missing %s (run build-pi.sh first)\n' "$file" >&2; exit 1; }
done
# The build must match the OS userland: 64-bit OS -> arm64, 32-bit -> armv7.
built="$(cat "$HERE/ARCH")"
case "$(getconf LONG_BIT)-$(uname -m)" in
  64-aarch64) expected=arm64 ;;
  32-armv7l | 32-aarch64) expected=armv7 ;;
  *) expected="unsupported ($(uname -m), $(getconf LONG_BIT)-bit)" ;;
esac
if [[ "$built" != "$expected" ]]; then
  printf 'this folder holds the %s build, but this system needs %s\n' "$built" "$expected" >&2
  exit 1
fi

if ! command -v tor >/dev/null; then
  apt-get update
  apt-get install -y tor
fi
install -d -m 0755 /etc/tor/torrc.d
install -m 0644 "$HERE/torrc-moire.conf" /etc/tor/torrc.d/moire.conf
if ! grep -qE '^%include /etc/tor/torrc.d/' /etc/tor/torrc; then
  printf '\n%%include /etc/tor/torrc.d/*.conf\n' >>/etc/tor/torrc
fi
systemctl restart tor

if ! id -u moire >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/moire --no-create-home --shell /usr/sbin/nologin moire
fi
install -d -m 0755 /opt/moire
install -m 0755 "$HERE/moire-node" /opt/moire/moire-node
[[ -e "$HERE/moire-node-ctl" ]] && install -m 0755 "$HERE/moire-node-ctl" /usr/local/bin/moire-node-ctl
[[ -e "$HERE/README.md" ]] && install -m 0644 "$HERE/README.md" /opt/moire/README.md
install -d -m 0755 /etc/moire
if [[ ! -e /etc/moire/moire-node.conf ]]; then
  install -m 0644 "$HERE/moire-node.conf" /etc/moire/moire-node.conf
fi
install -m 0644 "$HERE/moire-node.service" /etc/systemd/system/moire-node.service
systemctl daemon-reload
systemctl enable --now moire-node.service
systemctl --no-pager status moire-node.service || true
printf '\nMOIRÉ node installed. Connect a controller with: sudo -u moire moire-node-ctl\n'
printf 'Then apply the Tor-only firewall (README.md).\n'
