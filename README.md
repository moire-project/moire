# MOIRÉ — Stage 4

[![CI](https://github.com/moire-project/moire/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/moire-project/moire/actions/workflows/ci.yml)

MOIRÉ is a privacy-first desktop messaging app that runs entirely over Tor v3
onion services. It is built on the Cwtch v0.32.1 transport and adds, on top
of it, a post-quantum hybrid end-to-end ratchet, one onion address per
contact, fixed-size fully encrypted envelopes, constant-rate cover traffic,
encrypted file transfer, and emergency features (panic Nuke, duress decoy).

A Flutter UI talks to a Go bridge (`moire-bridge`) over JSON lines on
stdin/stdout; the bridge drives the Cwtch Go API, its SQLCipher storage and
Tor. A headless node (`moire-node`) runs the same engine 24/7 on a Raspberry
Pi.

> **Status:** self-audited, **not** independently audited. Read
> [Security & Audit Status](#security--audit-status) and
> [specifications/threat-model.md](specifications/threat-model.md) before
> relying on MOIRÉ.

## Contents

- [Architecture](#architecture)
- [MOIRÉ and Cwtch: technical comparison](#moiré-and-cwtch-technical-comparison)
- [Security & Audit Status](#security--audit-status)
- [Installation](#installation): [Tails OS](#tails-os) ·
  [Linux desktop](#linux-desktop-ubuntu--debian--mint) ·
  [Raspberry Pi always-on node](#raspberry-pi-247-always-on-node)
- [Building from source](#building-from-source)
- [Repository layout](#repository-layout)
- [License](#license)
- [Contact, Commercial Licensing & Support](#contact-commercial-licensing--support)

## Architecture

### Tor v3, one onion address per contact

- The profile you unlock (the *root profile*) never goes online and has no
  public address. It stores only an encrypted vault that maps contacts to
  sub-profiles.
- Every contact gets a dedicated, SQLCipher-encrypted Cwtch sub-profile with
  its own ed25519 key and Tor v3 onion address. Two contacts never see the
  same address, so they cannot link you through it. Once bound to its
  contact, a sub-profile refuses every other peer.
- Contacts are added only through one-time invitations
  (`moire-invite-v1:<onion>.<32-byte token>`): the first `HELLO` with the
  right token consumes it, any later attempt is rejected and blocked.
- **Burn Identity** removes one contact: its onion service is withdrawn from
  Tor and its keys, ratchet state and history are overwritten and deleted.
  Other contacts are not affected.

### Post-quantum hybrid Key Mesh (ML-KEM-768 + X25519)

A Double Ratchet whose asymmetric step is a hybrid key agreement — ML-KEM-768
encapsulation **and** X25519 — mixed into the root key with HKDF-SHA256. It
stays secure as long as either primitive holds.

- Symmetric step on every message: a new chain key and a single-use
  AES-256-GCM message key, overwritten after use (forward secrecy).
- Asymmetric step on every change of speaker: a fresh hybrid ratchet key
  pair; the previous private key is discarded (post-compromise security).
- The root key is bootstrapped from the invitation token, both onion
  addresses and both pinned hybrid identity keys. A 20-digit safety number
  lets both sides verify the keys out of band.

### Double Ratchet with header encryption

The ratchet header (hybrid ratchet public key, ML-KEM ciphertext, message
numbers N and PN) is encrypted with AES-256-GCM, following Signal's "Double
Ratchet with header encryption":

- per direction, a `HeaderKey` seals the headers of the current epoch and a
  `NextHeaderKey` those of the next one; every root step derives the next
  header key, so header keys rotate with the ratchet;
- the receiver tries its current header key, then the next one (new epoch),
  then the header keys of up to 32 past epochs, which keeps out-of-order
  delivery and replay detection working;
- the encrypted header is the associated data of the body: neither can be
  swapped or altered without detection, and a rejected envelope never changes
  the session state.

### Fixed 6144-character envelopes and cover traffic

- Every envelope — text, file slice, chaff or control packet — is exactly
  **6144 characters**: the base64 of **4608 bytes**, each of which is a random
  nonce or AES-GCM output. There is no plaintext prefix, version, counter or
  length. The packet type is inside the ciphertext.
- Envelopes are text because they travel as JSON strings inside Cwtch, whose
  frames are 8192 bytes; 6144 raw binary bytes would not fit once encoded.
- **Vuvuzela-inspired cover traffic** (Settings, "paranoid cover traffic"):
  in rounds of 5–10 s (`crypto/rand` jitter), every online contact receives
  exactly one envelope per round — a queued message, a file slice, or chaff —
  at a random offset that does not depend on its type. This is constant-rate
  peer-to-peer padding inspired by Vuvuzela's idea of fixed-size, always-on
  traffic; it is **not** a Vuvuzela mix network and does not hide that two
  onion services talk to each other.

### Encrypted chunked file transfer

- Paperclip button in a chat: `zip`, `pdf`, `png`, `jpg`, `gpx`, `txt` and
  `mcase` files, up to 10 MB.
- A file travels as one encrypted manifest (name, size, slice count,
  SHA-256) and fixed-size slices, each an ordinary 6144-character envelope:
  on the wire it cannot be told apart from messages or chaff, and no file
  metadata is ever visible.
- The receiver reassembles the slices **in RAM only**, verifies the SHA-256
  of the whole file before it can be saved, and never writes anything until
  you press *Save*. A missing slice or a hash mismatch fails the transfer
  and wipes the buffer. Buffers are zeroed on Burn Identity, close and Nuke.

### Panic Nuke with UI auto-close

A separate panic password (PBKDF2-SHA256 verifier), entered at unlock, asks
for confirmation, then stops MOIRÉ and Tor, overwrites and deletes the data
directory, clears every field and list in the UI, closes the bridge and
closes the window.

### Pre-built duress profile (< 0.1 s)

The duress password, entered at unlock, destroys the real data without any
question and opens an ordinary-looking decoy profile (configurable name, up
to two contacts with a short, back-dated history whose envelopes really went
through the ratchet).

- The decoy is **built when the duress password is configured**, encrypted
  with the duress password and unloaded immediately; its directory names are
  sealed in the access guard, which looks identical whether or not a duress
  password exists.
- At unlock the real keys leave RAM, the real data is moved into a hidden
  quarantine by renames on the same file system (each move is an atomic
  rename, independent of data size), and a fresh Cwtch application loads only
  the decoy: about **30 ms** after the password check in tests. The password
  check itself (PBKDF2, ~0.7 s) runs identically on every unlock.
- The quarantine is then overwritten and deleted in the background; stopping
  MOIRÉ and Nuke wait for it, and a quarantine left by a power loss is
  destroyed at the next start.

### Other features

- **Outbox and Tor watchdog:** messages wait in RAM while Tor or the contact
  is down and are sent in order when the connection is back.
- **Expiring messages:** 30 seconds or 5 minutes.
- **Clipboard hygiene:** copied invitations, addresses and safety numbers are
  erased from the clipboard after 20 seconds.
- **Storage modes:** *Persistent* (data beside the app, e.g. in Tails'
  Persistent folder) or *RAM-only* (`--ram-only`, data on a tmpfs, gone at
  shutdown).

## MOIRÉ and Cwtch: technical comparison

MOIRÉ uses Cwtch as its transport layer, so this compares layers rather than
rival products. The Cwtch column describes the Cwtch v0.32.1 library as
integrated in MOIRÉ and the Cwtch project's public documentation; check the
current Cwtch releases for changes.

| | Cwtch (v0.32.1) | MOIRÉ Stage 4 |
| --- | --- | --- |
| Network | Tor v3 onion services, peer to peer | Same (Cwtch transport), no clearnet fallback |
| Addresses | One onion address per profile, shared with all contacts | One onion address per contact (dedicated sub-profile) |
| End-to-end layer | Authenticated, encrypted tapir sessions over Tor (classical ed25519/X25519) | Additional Key Mesh Double Ratchet inside the Cwtch channel |
| Post-quantum | No | Hybrid ML-KEM-768 + X25519 in every ratchet step |
| Forward secrecy per message | Per session | Per message, with post-compromise healing |
| Header / metadata inside the channel | Cwtch message structure | Encrypted ratchet headers, fixed 6144-character envelopes |
| Cover traffic | No | Optional constant-rate rounds with chaff |
| Contact onboarding | Exchange of profile addresses | One-time invitation tokens, pinned hybrid keys, safety numbers |
| Groups | Yes (server-based and hybrid groups) | No |
| File transfer | Yes (Cwtch file sharing) | Encrypted manifest + fixed-size slices, ≤ 10 MB, SHA-256, RAM-only reassembly |
| Panic / duress | No | Panic Nuke; pre-built duress decoy |
| Platforms | Linux, Windows, macOS, Android | Linux desktop, Tails OS, Raspberry Pi node; Windows build documented; no mobile |
| Maturity | Developed by the Open Privacy Research Society since 2018 | New project, self-audited only |
| License | MIT | Source-available, non-commercial (see LICENSE) |

## Security & Audit Status

- **Self-audit:** MOIRÉ Stage 4 went through a rigorous internal self-audit:
  **163 automated tests** — 137 Go tests run with the race detector
  (`go test -race`), including multi-process integration tests with real
  encrypted Cwtch profiles, plus 26 Flutter widget tests — and a file-by-file
  review documented in [AUDIT-FINAL.txt](AUDIT-FINAL.txt).
- **No independent audit:** MOIRÉ has **not** yet been audited by an
  independent, paid third party. The Key Mesh construction follows the Signal
  Double Ratchet with header encryption and a hybrid KEM, but it is a custom
  protocol and must be treated as experimental.
- **Known limitations** (details in AUDIT-FINAL.txt and the threat model):
  - Clearing keys in RAM is best-effort: Go cannot guarantee zeroization of
    immutable strings (passwords, message text), runtime copies, or the
    internal state of ML-KEM/X25519 objects.
  - Overwriting files does not guarantee physical erasure on SSDs, flash,
    journaling or copy-on-write file systems, snapshots or backups.
  - Tor hides IP addresses, not the fact that two onion services exchange
    traffic, nor timing visible to a global observer.
  - Contacts from MOIRÉ 3.x cannot talk to Stage 4 (envelope format changed);
    they must be invited again.
  - File transfer has no retransmission; with cover traffic a large file can
    take hours.
  - While a duress password is configured, the data directory holds more
    encrypted profile directories than the real session uses.
  - The Raspberry Pi node, its firewall and the ARM builds were checked
    (unit tests, script syntax, systemd unit verification) but not yet run on
    Raspberry Pi hardware. A blind mailbox is not implemented.
- **Reporting vulnerabilities:** write to `moire.security@proton.me`.

## Installation

Release packages and `SHA256SUMS.txt` are published together; verify them
first:

```bash
sha256sum -c SHA256SUMS.txt
```

### Tails OS

Package: `moire-tails-stage4.zip` (Tails 7, Debian 13 userland).
**Verified on real Tails OS 7**, in both Persistent and `--ram-only` mode:
onion-grater authorization on `127.0.0.1:951`, Flutter UI on OpenGLES /
Impeller with no library errors, native `Apps → Internet → MOIRÉ` entry, and
a fully ephemeral RAM-only session.

1. In the Tails Welcome Screen, set an **administration password** and, to
   keep your data, unlock the **Persistent Storage**.
2. Unpack the package to `~/Persistent/moire-tails`. `unzip` is **not**
   preinstalled in Tails OS 7, so either:
   - in the **Files** app, right-click the zip → **Extract Here**, then move
     the `moire-tails` subfolder to `~/Persistent/moire-tails`; or
   - from a terminal:

     ```bash
     cd ~/Persistent && python3 -m zipfile -e moire-tails-stage4.zip .
     # python3 -m zipfile drops the executable bit; restore it:
     cd moire-tails
     chmod +x *.sh app/moire app/moire-bridge app/start-moire.sh tor/tor
     ```

3. Allow MOIRÉ to use Tails' Tor through **onion-grater (127.0.0.1:951)**,
   once per Tails session:

   ```bash
   cd ~/Persistent/moire-tails
   sudo ./setup-tails-onion-grater.sh
   ```

4. Start MOIRÉ:

   ```bash
   ./start-moire.sh             # Persistent mode: data in moire-tails/moire-data/
   ./start-moire.sh --ram-only  # RAM-only mode: nothing written to the USB stick
   ```

5. **Apps menu:** every start creates the `MOIRÉ` entry (with a
   *RAM-only session* action). To keep it across restarts, enable the
   Dotfiles feature of the Persistent Storage, or copy the ready-made entry:
   `cp moire.desktop ~/.local/share/applications/`.

MOIRÉ never starts its own Tor on Tails. Full instructions:
[packaging/tails/README.txt](packaging/tails/README.txt).

### Linux desktop (Ubuntu / Debian / Mint)

Package: `moire-linux-x86_64.tar.gz` (x86_64, glibc 2.39 or newer: Ubuntu
24.04+, Debian 13, Linux Mint 22+). The launcher uses the system's libraries
first and the bundled ones (from Debian 13) only where the system lacks a
library or has an older one; tested on Ubuntu 26.04 under WSLg.

```bash
tar -xzf moire-linux-x86_64.tar.gz
cd moire-linux-x86_64
./start-moire-linux.sh              # or: ./start-moire-linux.sh --ram-only
```

The launcher uses the **system Tor** when its control port answers —
`127.0.0.1:9051` first, `127.0.0.1:951` as fallback — and otherwise the Tor
bundled in the package. To use the system Tor, enable its control port once:

```bash
sudo apt install tor
printf 'ControlPort 127.0.0.1:9051\nCookieAuthentication 1\nCookieAuthFileGroupReadable 1\n' | sudo tee -a /etc/tor/torrc
sudo usermod -aG debian-tor "$USER"   # then log out and in
sudo systemctl restart tor
```

### Raspberry Pi 24/7 always-on node

Package: `moire-raspberry-pi.tar.gz` — the node's source with all Go
dependencies vendored (builds offline), `build.sh`, the systemd unit, the
Tor-only firewall and the installer. Supported: Raspberry Pi OS / Debian,
32-bit (ARMv7: Pi 2/3/4/Zero 2 W) and 64-bit (ARM64: Pi 3/4/5).

On the Pi (Go 1.26 or newer and `gcc` installed):

```bash
tar -xzf moire-raspberry-pi.tar.gz && cd moire-raspberry-pi
./build.sh                                   # native build for this Pi
cd dist/raspberry-pi/<armv7|arm64>
sudo ./install-node.sh                       # Tor, user, /opt/moire, systemd
sudo SSH_ALLOW_CIDR=192.168.1.0/24 ./firewall-tor-only.sh apply
```

Then drive the node over SSH with `sudo -u moire moire-node-ctl` (bridge
requests as JSON lines). The node keeps its profile online while no
controller is connected. Cross-compiling from a PC, the firewall's DHCP/NTP
options, and unattended unlock with an encrypted systemd credential are
described in [packaging/raspberry-pi/README.md](packaging/raspberry-pi/README.md).

## Building from source

Requirements: Go (version in `go.mod`), GCC (cgo for SQLCipher), Tor, and the
Flutter Linux desktop toolchain (`clang`, `cmake`, `ninja-build`,
`pkg-config`, `libgtk-3-dev`, `liblzma-dev`, `libstdc++-12-dev`).

```bash
./build_linux.sh                 # bundle in ui/build/linux/x64/release/bundle/
./package_tails.sh <output-dir>  # portable Tails / Linux package
./package_release.sh             # all release archives and SHA256SUMS.txt in dist/
```

Build release packages on Debian 13 (glibc 2.41, the base of Tails 7):
`package_release.sh` refuses to package any binary or bundled library that
needs a newer glibc than Tails provides (`MAX_GLIBC`, default 2.41).

Tests:

```bash
go test -race -count=1 ./...
cd ui && flutter analyze && flutter test
```

The Go integration tests run several real, encrypted Cwtch profiles in one
process (no network) and relay their messages exactly as Cwtch delivers them.

Windows: see [bridge/README.md](bridge/README.md) (cgo with MinGW-w64; Flutter
with Visual Studio "Desktop development with C++").

### Data directory

Default `moire-data/` beside the bridge executable; override with
`MOIRE_DATA_DIR`. MOIRÉ marks the directory with `.moire-data`, refuses to
adopt a non-empty directory it did not create, and holds an OS-level lock, so
several instances run side by side with separate data directories.

### Tor configuration

| Variable | Effect |
| --- | --- |
| `MOIRE_TOR_MODE=system` | Use the system Tor (always on Tails) |
| `MOIRE_TOR_CONTROL_ADDR` | Control port(s) to try, in order: `127.0.0.1:9051,127.0.0.1:951` (IP literals only, never DNS) |
| `MOIRE_TOR_EXECUTABLE` | Bundled-Tor mode: the Tor binary |
| `MOIRE_TOR_SOCKS5_PROXY` | Bundled-Tor mode: upstream SOCKS5 proxy |

## Repository layout

| Path | Contents |
| --- | --- |
| `ui/` | Flutter desktop app, bridge client, widget tests. |
| `cmd/moire-bridge/` | Bridge executable launched by the UI. |
| `cmd/moire-node/` | Headless always-on node: same engine, bridge protocol on an owner-only Unix socket. |
| `bridge/` | JSON-lines protocol server (requests, responses, events). |
| `cwtch/` | Cwtch integration: Tor, sub-profiles, invitations, messaging, outbox and cover rounds, file transfer, duress decoy, Burn Identity. |
| `internal/moireproto/` | Key Mesh ratchet with header encryption, file manifests and slices, invitations, hybrid identity keys, safety numbers. |
| `internal/tor/` | Control-port addresses and the in-process control relay. |
| `privacy/` | Data-directory safety, panic password, duress access guard, quarantine and secure erase. |
| `packaging/tails/`, `packaging/linux/`, `packaging/raspberry-pi/` | Launchers, onion-grater helper, Apps-menu entry, systemd unit, Tor-only firewall, Pi build and install scripts. |
| `specifications/threat-model.md` | Threat model and security limits. |
| `AUDIT-FINAL.txt` | Stage 4 self-audit report. |

## License

MOIRÉ is **source-available** under the [MOIRÉ Source-Available Dual
License](LICENSE). It is free for personal use, academic research,
journalism, activists and non-profit organizations, and everyone may inspect
and audit the source. Commercial use, integration into commercial products
and commercial redistribution require a separate commercial license.
Third-party components (Cwtch, Tor, Flutter, SQLCipher and others) remain
under their own licenses. The software is provided "AS IS", without warranty.

## Contact, Commercial Licensing & Support

- **Security & Commercial Licensing Contact:** `moire.security@proton.me`
- **Monero (XMR) Support:** `8AmsU1xVB7vQhLSHujyFBSAw393hCR3hD2ihmNAPS3CEA6Aa6PHfjB1PaG1dWSJvckgd1wQfS1khPgSrwNUGGykfLgNJGmX`
