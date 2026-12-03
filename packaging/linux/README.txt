MOIRÉ for Linux desktops (Ubuntu, Debian, Mint) — Stage 4
==========================================================

MOIRÉ is a private messaging app over Tor onion services: one onion address per
contact, a post-quantum hybrid (ML-KEM-768 + X25519) Double Ratchet with
encrypted headers, fixed 6144-character envelopes, optional cover traffic
and encrypted file transfer.


1. Start
--------

    ./start-moire-linux.sh              data kept in moire-data/ here
    ./start-moire-linux.sh --ram-only   data on a RAM file system, gone at
                                        logout or reboot

The package needs an x86_64 system with glibc 2.39 or newer. glibc itself is
not bundled. The libraries in lib/ come from Debian 13; the launcher uses
your system's libraries first and adds a bundled one only when the system
lacks it or has an older version (it prints which). This matters on newer
distributions, whose graphics drivers (Mesa/EGL) do not work with older
display libraries. MOIRE_BUNDLED_LIBS=all forces every bundled library.


2. Tor
------

The launcher uses the system Tor when its control port answers:
127.0.0.1:9051 first, then 127.0.0.1:951. If neither answers, it uses the
Tor bundled in tor/. MOIRÉ never connects to anything except Tor.

To use the system Tor (recommended: it is updated by your distribution):

    sudo apt install tor
    printf 'ControlPort 127.0.0.1:9051\nCookieAuthentication 1\nCookieAuthFileGroupReadable 1\n' | sudo tee -a /etc/tor/torrc
    sudo usermod -aG debian-tor "$USER"      (then log out and in)
    sudo systemctl restart tor

MOIRE_TOR_CONTROL_ADDR=<ip>:<port>[,<ip>:<port>...] chooses the control
ports, tried in that order.


3. Security
-----------

Settings (gear icon, with a profile open): panic password (confirm, destroy
all data, close the window) and duress password (destroys the real data
without asking and opens a decoy profile prepared in advance).

MOIRÉ has been self-audited (AUDIT-FINAL.txt) but not independently audited.
Overwriting files does not guarantee physical erasure on SSDs or flash.

License: LICENSE. Third-party licenses: THIRD-PARTY-NOTICES.txt.
Contact: moire.security@proton.me
