# Tails replica: live test against the real Tails userland

`run.sh` tests a built MOIRÉ Tails package against the software of an official
Tails image, live over the Tor network, without booting a VM:

```bash
tests/tails-replica/run.sh tails-amd64-7.17.1.img path/to/moire-tails [work-dir]
```

The image's `live/filesystem.squashfs` is extracted once (about 6 GB) and
becomes the root (`pivot_root`) of new user, network, mount and PID
namespaces. Inside it, Tails' own files run as on Tails:

| Component | As on Tails |
| --- | --- |
| Tor 0.4.9.16 | `/usr/share/tor/tor-service-defaults-torrc` + `/etc/tor/torrc` (ControlPort 9052, SocksPort 9050, `User debian-tor`, Sandbox) |
| onion-grater | `/usr/local/lib/onion-grater --listen-address 0.0.0.0` on port 951 with `/etc/onion-grater.d/*.yml`, in a private mount namespace with an empty `/home` and `/tmp` (`ProtectHome=yes`, `PrivateTmp=yes`), plus `--debug` for logs |
| Firewall | `ferm /etc/ferm/ferm.conf` (amnesia uid 1000, debian-tor, transparent proxy, `log_reject`) |
| Users | `amnesia` (uid 1000, created at boot by live-config on Tails), `debian-tor`, root |
| Python, stem, psutil, PyYAML, glibc | Tails' own |

Then `setup-tails-onion-grater.sh` from the package runs as root with
`SUDO_USER=amnesia` (as `sudo` does), and `driver.py` starts `moire-bridge`
instances as `amnesia` and plays the live scenario: handshake, messages,
expiry, a third instance replaying the invitation, onion-grater and Tor killed
and restarted mid-chat, Burn Identity with a SOCKS check that the old onion is
gone, and an audit of onion-grater's log, the firewall counters and the
bridges' stderr. Results: `<work-dir>/logs/<timestamp>/report.json`.

Differences from a booted Tails, all outside what MOIRÉ touches:

- no systemd: services are started by `stage2.sh` with the unit's arguments;
  a `systemctl` shim answers `is-active onion-grater`;
- Tor's network is enabled with `--DisableNetwork 0` instead of the Tor
  Connection assistant; logs go to a file instead of syslog;
- ferm's rules are loaded through iptables' nf_tables backend (the WSL kernel
  has no legacy x_tables); the rules are the same;
- AppArmor is not active, as for any unconfined program on Tails (MOIRÉ has
  no AppArmor profile, so onion-grater matches it by executable path either
  way); no GNOME session, Tor Browser or other applications run;
- the namespace reaches the Internet through `pasta` (no port forwarding).

Requirements: util-linux `unshare`, `newuidmap`/`newgidmap` (package
`uidmap`) with a subordinate ID range for your user, `pasta` (package
`passt`), `unsquashfs`, `mtools`.
