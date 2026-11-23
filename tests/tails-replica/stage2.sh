#!/bin/bash
# Inside the Tails root filesystem, as root: bring up Tails' firewall, Tor and
# onion-grater the way Tails does, install MOIRÉ's onion-grater profile with
# the packaged helper, then run the live scenario (driver.py).
set -uo pipefail
export LOGS=/run/replica/logs
HARNESS=/run/replica/harness
PKG=/home/amnesia/Persistent/moire-tails
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
log() { printf '[stage2] %s\n' "$*" | tee -a "$LOGS/stage2.log"; }

grep -E '^(NAME|VERSION)=' /etc/os-release | tee -a "$LOGS/stage2.log"

# amnesia (uid 1000) is created at boot by live-config on Tails.
if ! id amnesia >/dev/null 2>&1; then
  useradd -u 1000 -U -d /home/amnesia -s /bin/bash amnesia
fi
chown -R amnesia:amnesia /home/amnesia
log "user: $(id amnesia)"

# Tails' firewall (/etc/ferm/ferm.conf) through iptables' nf_tables backend:
# this kernel has no legacy x_tables tables. The rules are the same.
for t in iptables ip6tables; do
  for suffix in "" -restore -save; do
    ln -sf "/usr/sbin/$t-nft$suffix" "/etc/alternatives/$t$suffix"
  done
done
ip link set lo up
# Tor Browser's network namespace endpoint (torrc binds 10.200.1.1:9050).
ip link add veth-tbb type dummy && ip addr add 10.200.1.1/24 dev veth-tbb && ip link set veth-tbb up
# ferm prefers any executable *-legacy tool, so for its run only (private
# mount namespace) the legacy paths are wrappers around the nft tools.
mkdir -p /run/replica/nftwrap
for t in iptables ip6tables; do
  for suffix in "" -restore -save; do
    printf '#!/bin/sh\nexec /usr/sbin/%s-nft%s "$@"\n' "$t" "$suffix" >"/run/replica/nftwrap/$t$suffix"
    chmod 755 "/run/replica/nftwrap/$t$suffix"
  done
done
if unshare -m bash -c 'for t in iptables ip6tables; do for s in "" -restore -save; do
      mount --bind /run/replica/nftwrap/$t$s /usr/sbin/$t-legacy$s; done; done
      exec ferm /etc/ferm/ferm.conf' >"$LOGS/ferm.log" 2>&1; then
  log "ferm: Tails firewall loaded"
else
  log "ferm: FAILED (see ferm.log)"; exit 1
fi
iptables-save >"$LOGS/iptables-after-ferm.txt"
ip6tables-save >"$LOGS/ip6tables-after-ferm.txt"

# Tails' Tor: /usr/share/tor/tor-service-defaults-torrc + /etc/tor/torrc.
# DisableNetwork 0 replaces the Tor Connection assistant; logs go to a file
# because there is no syslog; RunAsDaemon 0 keeps it supervised here.
mkdir -p /run/tor && chown debian-tor:debian-tor /run/tor && chmod 02750 /run/tor
chown -R debian-tor:debian-tor /var/lib/tor
start_tor() {
  : >"$LOGS/tor.log"; chown debian-tor "$LOGS/tor.log"
  tor --defaults-torrc /usr/share/tor/tor-service-defaults-torrc -f /etc/tor/torrc \
    --DisableNetwork 0 --RunAsDaemon 0 --Log "notice file $LOGS/tor.log" >/dev/null 2>&1 &
  echo $! >/run/replica/tor.pid
}
start_tor
for _ in $(seq 1 360); do grep -q 'Bootstrapped 100' "$LOGS/tor.log" && break; sleep 1; done
if grep -q 'Bootstrapped 100' "$LOGS/tor.log"; then log "tor: $(tor --version | head -1) bootstrapped"; else log "tor: no bootstrap"; exit 1; fi

# onion-grater exactly as onion-grater.service runs it (ExecStart with
# --listen-address 0.0.0.0, ProtectHome=yes, PrivateTmp=yes), plus --debug
# so that every command and filter decision is logged.
start_onion_grater() {
  unshare -m bash -c 'mount -t tmpfs tmpfs /home && mount -t tmpfs tmpfs /tmp &&
    exec /usr/local/lib/onion-grater --listen-address 0.0.0.0 --debug' >>"$LOGS/onion-grater.log" 2>&1 &
  echo $! >/run/replica/onion-grater.pid
  for _ in $(seq 1 50); do ss -Hltn 'sport = :951' | grep -q 951 && return 0; sleep 0.2; done
  return 1
}
start_onion_grater && log "onion-grater: $(ss -Hltn 'sport = :951' | awk '{print $4}')" || { log "onion-grater did not start"; exit 1; }
export -f start_tor start_onion_grater

# The packaged helper, as `sudo ./setup-tails-onion-grater.sh` from amnesia
# would run it (sudo sets SUDO_USER). systemd is not running here: a shim
# answers `systemctl is-active onion-grater` from the real process.
mkdir -p /run/replica/bin
cat >/run/replica/bin/systemctl <<'EOF'
#!/bin/bash
case "$*" in
  *is-active*onion-grater*) pgrep -f /usr/local/lib/onion-grater >/dev/null ;;
  *) echo "systemctl shim: $*" >&2; exit 0 ;;
esac
EOF
chmod 755 /run/replica/bin/systemctl
if (cd "$PKG" && PATH=/run/replica/bin:$PATH SUDO_USER=amnesia ./setup-tails-onion-grater.sh) >"$LOGS/setup.log" 2>&1; then
  log "setup-tails-onion-grater.sh: OK"; cat "$LOGS/setup.log"
else
  log "setup-tails-onion-grater.sh: FAILED"; cat "$LOGS/setup.log"; exit 1
fi
cp /etc/onion-grater.d/moire.yml "$LOGS/moire.yml"

# Live scenario: bridges run as amnesia; the driver (root) also plays the
# failures (onion-grater / Tor killed and restarted).
python3 -I "$HARNESS/driver.py" "$PKG" "$LOGS"
status=$?

iptables -L -v -n -x >"$LOGS/iptables-counters.txt" 2>&1
iptables -t nat -L -v -n -x >>"$LOGS/iptables-counters.txt" 2>&1
pkill -f /usr/local/lib/onion-grater; kill "$(cat /run/replica/tor.pid)" 2>/dev/null
log "driver exit status $status"
exit $status
