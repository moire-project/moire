# MOIRÉ always-on node — Raspberry Pi

`moire-node` runs MOIRÉ headless, 24/7, over the Pi's own Tor daemon. It
holds one MOIRÉ profile: its per-contact onion services stay reachable, so
contacts can deliver messages and files at any time. You read and send by
connecting a controller to the node.

What it is not: a **blind mailbox** (store-and-forward for another device
without that device's keys) needs protocol support MOIRÉ does not have yet.
This build does not implement it.

## Files

| File | Installed as | Purpose |
|---|---|---|
| `moire-node` | `/opt/moire/moire-node` | the node (engine + bridge protocol on a Unix socket) |
| `moire-node.service` | `/etc/systemd/system/` | systemd unit, sandboxed, localhost-only network |
| `moire-node.conf` | `/etc/moire/moire-node.conf` | environment (no secrets) |
| `torrc-moire.conf` | `/etc/tor/torrc.d/moire.conf` | control port 9051 on loopback, cookie auth |
| `firewall-tor-only.sh` | — | iptables/ip6tables: only Tor leaves the Pi |
| `moire-node-ctl` | `/usr/local/bin/` | terminal controller (socat) |
| `install-node.sh` | — | installer |
| `build-pi.sh` | — | cross-compiles ARMv7 and ARM64 |

## Build (on a PC)

SQLCipher is C, so cgo and a cross C compiler are needed:

    sudo apt install gcc-arm-linux-gnueabihf gcc-aarch64-linux-gnu
    ./packaging/raspberry-pi/build-pi.sh all

`dist/raspberry-pi/armv7/` (32-bit Raspberry Pi OS: Pi 2/3/4/Zero 2 W) and
`dist/raspberry-pi/arm64/` (64-bit OS: Pi 3/4/5) each contain the binaries,
the files above and `SHA256SUMS`. On the Pi itself you can build natively:
`CC_ARM64=gcc ./packaging/raspberry-pi/build-pi.sh arm64`.

## Install (on the Pi)

Copy the folder that matches the OS (`getconf LONG_BIT`: 64 → arm64,
32 → armv7), then:

    sudo ./install-node.sh

## Tor-only firewall

    sudo SSH_ALLOW_CIDR=192.168.1.0/24 ./firewall-tor-only.sh apply
    sudo netfilter-persistent save      # keep it after reboot (iptables-persistent)

Only the `debian-tor` user may open network connections; IPv6 is loopback
only; incoming traffic is limited to SSH from `SSH_ALLOW_CIDR`. The node
itself is additionally fenced to localhost by systemd (`IPAddressDeny=any`).
Run `remove` to restore the previous rules.

Two things the strict default blocks, on purpose:

- **DHCP** — give the Pi a static address, or `ALLOW_DHCP=1`.
- **Clock** — the Pi has no battery-backed clock and Tor refuses to work
  when the clock is far off. Use an RTC module, or `ALLOW_NTP=1` (lets
  systemd-timesyncd use NTP outside Tor; this reveals to your network that a
  machine syncs its clock, nothing about MOIRÉ).

System updates also need the network: allow them temporarily
(`firewall-tor-only.sh remove`) or use `apt-transport-tor`.

## Using the node

    ssh -t pi 'sudo -u moire moire-node-ctl'

then type bridge requests (one JSON object per line), for example:

    {"id":"1","operation":"create_profile","name":"node","password":"..."}
    {"id":"2","operation":"open_profile","profile_id":"..."}
    {"id":"3","operation":"create_invitation","label":"Ana"}
    {"id":"4","operation":"list_messages","conversation_id":1}

The node keeps running when the controller disconnects. One controller at a
time; the socket accepts only the `moire` user.

### Unattended unlock after a reboot (optional)

Without it, after every reboot you connect once and send `load_profiles` +
`open_profile`. To unlock automatically, store the password as an encrypted
systemd credential (tied to this Pi's TPM/host key, never in the unit file
or environment):

    printf '%s' 'the profile password' | sudo systemd-creds encrypt --name=moire-password - /etc/moire/moire-password.cred
    sudo systemctl edit moire-node    # add: [Service] LoadCredentialEncrypted=moire-password:/etc/moire/moire-password.cred
    sudo systemctl restart moire-node

Anyone who gets root on the running Pi can then open the profile: weigh this
against the convenience.

## Notes

- Data lives in `/var/lib/moire` (0700, user `moire`). Panic/Nuke and the
  duress password work as on the desktop.
- The node logs errors only, with onion addresses redacted:
  `journalctl -u moire-node`.
