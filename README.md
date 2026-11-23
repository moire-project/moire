# MOIRÉ

MOIRÉ is a desktop messenger built on the Cwtch v0.32.1 Tor v3
transport. A Flutter UI talks to a Go bridge (`moire-bridge`) over JSON lines
on stdin/stdout; the bridge drives the official Cwtch Go API, its SQLCipher
storage and a private Tor process. On top of Cwtch, MOIRÉ adds per-contact
identities, one-time invitations, the Moire Key Mesh ratchet (hybrid
ML-KEM-768 + X25519), cover traffic, expiring messages and a panic mode.

The custom protocol has unit and integration tests but has **not** been
independently audited. Read [specifications/threat-model.md](specifications/threat-model.md)
before relying on it.

## Repository layout

| Path | Contents |
| --- | --- |
| `ui/` | Flutter desktop app (`lib/main.dart`), bridge client with a serialized stdin write queue (`lib/bridge_client.dart`, `lib/line_writer.dart`), widget tests. |
| `cmd/moire-bridge/` | The bridge executable launched by the UI. |
| `bridge/` | JSON-lines protocol server (one response per request, plus asynchronous events). |
| `cwtch/` | Cwtch integration: Tor start-up and isolation (`native.go`), system Tor / Tails (`system_tor.go`), Tor watchdog, per-contact sub-profiles, invitations, Burn Identity, messaging and expiry (`mesh.go`), outbox and cover rounds (`outbox.go`), duress decoy (`duress.go`), contact vault (`vault.go`), instance lock, orphan-Tor reaper. |
| `internal/moireproto/` | Key Mesh ratchet (`mesh.go`), invitation and handshake encoding (`invite.go`), hybrid identity keys (`envelope.go`), safety numbers, expiring-message payloads. |
| `privacy/` | Data-directory resolution, marking and migration; panic password; duress access guard; secure erase. |
| `tests/` | Engine and data-path tests using fake cores. |
| `specifications/` | Threat model and security limits. |
| `build_linux.sh`, `package_tails.sh`, `packaging/tails/` | Linux release build and portable Tails package (launcher, onion-grater helper, README). |

## Architecture

### Identities: one onion address per contact

- The profile you unlock (the *root profile*) never goes online and has no
  public address. It stores only an encrypted vault mapping contacts to
  sub-profiles. Cwtch autostart is disabled and "appear offline" is set for
  it, and its protocol engine is deactivated.
- Every contact gets a dedicated, SQLCipher-encrypted Cwtch sub-profile with
  its own ed25519 key and v3 onion address, created with the root profile's
  password. Contacts therefore cannot link the user through a shared address.
  The UI shows a single contact list.
- Once a sub-profile is bound to its contact, its Cwtch engine refuses all
  unknown peers (re-applied whenever Cwtch recreates the engine).

### One-time invitations

1. **New invitation** creates a sub-profile and shows
   `moire-invite-v1:<onion>.<32-byte token>`. Send it over a channel you trust.
2. **Accept invitation** creates the invitee's own sub-profile and sends
   `HELLO{token, hybrid key}` over Cwtch (end-to-end encrypted and
   authenticated to both onion addresses).
3. The first HELLO with the correct token consumes the invitation. Any later
   attempt from another onion is rejected and its conversation blocked.
   The inviter replies `HELLO-ACK{hybrid key}`; both sides pin the keys and
   derive the Key Mesh root key from the token, both addresses and both keys.
4. The invitee sends an encrypted confirmation; the inviter answers with one,
   and both can chat.

Cwtch drops messages sent while a connection is down, so the invitee re-sends
what it still owes. Resends back off exponentially (20 s doubling up to 15 min)
and stop after 40 attempts (about 8 hours); the contact is then shown as
*stalled* and can be burned.

### Moire Key Mesh

A Double Ratchet whose asymmetric step is a hybrid ML-KEM-768 + X25519
agreement and whose derivations all use HKDF-SHA256:

- the chain key advances on every message sent and received; each message key
  is used for one AES-256-GCM operation and then overwritten;
- every change of speaker generates a fresh hybrid ratchet key pair and
  discards the previous private key (forward secrecy and post-compromise
  security);
- envelopes are always exactly 6144 bytes (`MOIRE/2:` + base64); the packet
  type (message, chaff, control) is inside the ciphertext;
- out-of-order messages use bounded skipped keys; re-delivered envelopes
  (Cwtch re-sends unacknowledged messages on reconnect) are recognised and
  dropped without error; tampered envelopes are rejected and leave the state
  unchanged;
- the ratchet state is saved before an envelope is sent, atomically
  (temporary file, fsync, rename) in `moire-mesh.session` inside the
  sub-profile directory, encrypted with AES-256-GCM under a random key kept
  in the sub-profile's SQLCipher database. A failed write is reported with
  its real cause and nothing is sent.

Wiping keys from RAM is best-effort: Go does not guarantee zeroization of the
internal state of ML-KEM/X25519 objects, of immutable strings, or of memory
moved by the runtime.

### Burn Identity

The flame icon on a contact removes it from the vault, shuts its sub-profile
down (closing its database; Cwtch's onion listener issues `DEL_ONION`, so the
address disappears from Tor), then overwrites and deletes the sub-profile
directory: Cwtch keys, Key Mesh state and history. Other contacts are not
affected. The contact is not notified. An interrupted burn is completed on the
next profile open (orphaned sub-profiles are deleted).

### Other features

- **Safety numbers**: a 20-digit number derived from both sub-profile hybrid
  keys, to be compared out of band. Keys are pinned on first use (TOFU).
- **Expiring messages**: 30 seconds or 5 minutes; the expiry is encrypted with
  the message and expired rows are deleted while the profile is open and on
  the next open.
- **Paranoid cover traffic** (Settings): rounds every 5–10 seconds
  (`crypto/rand` jitter); in each round every online, established contact
  receives exactly one 6144-byte Key Mesh envelope, a queued real message or
  chaff, sent at a random offset independent of its type. The UI shows
  sent/filtered counts. This is peer-to-peer padding, not a Vuvuzela-style
  mix network.
- **Outbox and Tor watchdog**: real messages are queued in RAM (shown as
  *queued*) while Tor is down or the contact is unreachable, and sent in order
  when the connection is back; the watchdog reports Tor outages to the UI and
  reconnects a lost control connection.
- **Clipboard**: copied invitations, `.onion` addresses and safety numbers are
  erased from the clipboard after 20 seconds.
- **Panic mode**: a separate panic password (PBKDF2-SHA256 verifier). Entering
  it at unlock asks for confirmation, then stops MOIRÉ/Tor and overwrites and
  deletes the data directory. Erasure is best-effort on SSDs, journaling or
  copy-on-write file systems, snapshots and backups.
- **Duress password** (Settings): entered at unlock, it silently erases all
  real data, exactly what Nuke Mode erases, without any confirmation, and
  opens an ordinary-looking decoy profile (configurable name, up to two
  harmless contacts with a short history) that the duress password unlocks
  from then on. See the threat model for what it cannot hide.

## Data directory and multiple instances

- Default: `moire-data/` beside the bridge executable. (It is not `data/`:
  that directory holds the Flutter engine assets. Data from MOIRÉ 2.x in
  `data/` is migrated automatically on first start.)
- Override with `MOIRE_DATA_DIR`. Relative values are resolved from the bridge
  executable directory. The UI passes its resolved path to the bridge.
- MOIRÉ marks the directory with a `.moire-data` file and refuses to adopt a
  non-empty directory it did not create, the filesystem root, or the home
  directory (or any of its parents). Panic mode only erases a marked directory.
- An OS-level lock (`.moire-instance.lock`) stops two bridges from sharing a
  data directory. Each instance runs its own Tor with kernel-assigned loopback
  SOCKS/control ports and its `DataDirectory` and `PidFile` inside the data
  directory, so instances run side by side:

  ```bash
  MOIRE_DATA_DIR=./data-alice ./start-moire.sh &
  MOIRE_DATA_DIR=./data-bob   ./start-moire.sh &
  ```

- A Tor process orphaned by a crashed bridge is terminated on the next start.

## Tor

Cwtch's native Tor ACN is the only transport; there is no clearnet fallback.
Tor is configured with `ClientOnly 1` and onion-only SOCKS. An optional
upstream SOCKS5 proxy (Settings, or `MOIRE_TOR_SOCKS5_PROXY`) is passed to Tor
as `Socks5Proxy`. The Tor executable is found on `PATH` or given by
`MOIRE_TOR_EXECUTABLE`.

**Tails OS / system Tor.** On Tails (or with `MOIRE_TOR_MODE=system`) MOIRÉ
never starts its own Tor: it attaches to the system Tor's control port and
creates its onion services there with `ADD_ONION`. It tries `127.0.0.1:951`
(onion-grater on Tails 7.x) and then `127.0.0.1:9051` (Whonix, a plain system
Tor); `MOIRE_TOR_CONTROL_ADDR=<ip>:<port>` (or the older
`MOIRE_TOR_CONTROL_PORT`) overrides both. Cwtch reaches the control port
through a small in-process relay (`internal/tor`) that answers a filtered
`GETINFO net/listeners/socks` with Tails' SOCKS port `127.0.0.1:9050`. MOIRÉ
first checks that every other command it needs is allowed and refuses to
start otherwise. Run `sudo ./setup-tails-onion-grater.sh` from the Tails
package once per Tails session to install the onion-grater profile (see
`packaging/tails/README.txt`). `tests/tails-replica/` runs a package live
against the real Tails userland (Tor, onion-grater, firewall) extracted from
an official Tails image.

## Building

### Linux

Install Go (see `go.mod`), GCC, Tor and the Flutter Linux desktop dependencies
(`clang`, `cmake`, `ninja-build`, `pkg-config`, `libgtk-3-dev`,
`liblzma-dev`, `libstdc++-12-dev`). Then, from any directory:

```bash
/path/to/moire/build_linux.sh
```

The bundle is written to `ui/build/linux/x64/release/bundle/` with `moire`,
`moire-bridge` and the `start-moire.sh` launcher. The UI resolves symbolic
links to its executable, so launching through `/usr/local/bin/moire` works.

### Tails package

`package_tails.sh [output-dir]` builds the Linux bundle and assembles it with
the Tor executable (`tor` on `PATH`, or `TOR_BINARY`) and its resolved
non-glibc shared libraries, plus the files in `packaging/tails/`: the
launcher, the onion-grater helper, the shortcut icon and the user README. It
strips any runtime data from the bundle and refuses to package profiles. Build
it on a system compatible with the target Tails release (Debian 13 / glibc
2.41 for Tails 7); glibc is not bundled. Launch it with `start-moire.sh`,
which also creates one-click shortcuts in the Apps menu and on the Desktop.

### Windows

See [bridge/README.md](bridge/README.md). The SQLCipher driver needs CGO with
a MinGW-w64 GCC; the Flutter Windows build needs Visual Studio with the
"Desktop development with C++" workload.

## Testing

```bash
go test -race ./...
cd ui && flutter analyze && flutter test
```

The Go integration tests run several real, encrypted Cwtch profiles in one
process (no network) and relay their messages exactly as Cwtch delivers them.
