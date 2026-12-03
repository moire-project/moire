# MOIRÉ threat model

## Scope and security assumptions

MOIRÉ is a desktop client built on Cwtch v0.32.1. Cwtch/Tor v3 provides
anonymous peer-to-peer transport; MOIRÉ adds an application envelope before a
message is passed to Cwtch. The custom protocol has not received an independent
cryptographic audit. Standard-library primitives do not by themselves make the
overall protocol or its integration formally secure.

The model assumes the operating system, running process, Go toolchain, and
recipient device are not already compromised. A local administrator, malware
with access to an unlocked profile, a recipient taking screenshots, or a peer
copying a message can defeat protections that operate only inside MOIRÉ.

## Message encryption and identity (Moire Key Mesh)

Every message, chaff packet and control packet is sealed by the Moire Key
Mesh (`internal/moireproto/mesh.go`), a Double Ratchet whose asymmetric step is
a hybrid ML-KEM-768 + X25519 agreement and whose derivations are all
HKDF-SHA256:

- Symmetric step on every message sent and received: the chain key is replaced
  by HKDF(chain) -> (next chain key, message key). Each message key is used for
  one AES-256-GCM operation and then overwritten.
- Asymmetric step on every change of speaker: the sender generates a fresh
  hybrid ratchet key pair, encapsulates to the peer's latest ratchet key with
  ML-KEM-768, runs X25519 against it and mixes both secrets into the root key.
  The previous ratchet private key is discarded.
- Envelopes are exactly 6144 characters: base64 of 4608 bytes, with no
  plaintext prefix, version or counter. The ratchet header is encrypted
  (Signal "header encryption"): AES-256-GCM under a header key per direction;
  every root step also derives the next epoch's header key (NextHeaderKey),
  and the first two come from the bootstrap secret. Every decoded byte is a
  random nonce or AES-GCM output. The text form is required because
  envelopes travel as JSON strings inside Cwtch (8192-byte tapir frames).
  The packet type is inside the ciphertext; the encrypted header is the
  associated data of the body. Skipped-message keys and the header keys of
  the last 32 receive epochs are kept (bounded) only for out-of-order
  delivery. Re-delivered envelopes (Cwtch re-sends unacknowledged messages
  after a reconnect) are recognised from the message counter or a past
  epoch's header key and dropped silently, without key-encapsulation work or
  state change. Sessions stored by MOIRÉ 3.x (plaintext headers) cannot be
  upgraded: such contacts must be invited again.

This gives forward secrecy (a state captured later cannot open earlier
messages) and post-compromise security once both sides have spoken again. The
first epoch is protected by the bootstrap secret and the inviter's sub-profile
key; compromise of both before the first reply exposes that first epoch only.
The construction is unit-tested but has not been independently audited.

Ratchet state is persisted after every operation, before the
corresponding envelope is sent: it is encrypted with AES-256-GCM under a
random per-sub-profile key (stored once in that sub-profile's SQLCipher
database) and atomically replaced in `moire-mesh.session` inside the
sub-profile directory, which Burn Identity and Nuke Mode erase. It is not
stored as a Cwtch profile attribute, because Cwtch discards storage errors on
that path and publishes attribute values on its event bus. An old file's
blocks may persist on disk after replacement. MOIRÉ overwrites every key buffer it owns, but
Go offers no guaranteed zeroization of the internal state of ML-KEM/X25519
objects, of immutable strings, or of memory moved by the runtime, and SQLite
may keep old pages until they are reused. Erasure from RAM and disk is
therefore best-effort.

## Per-contact identities and invitations

The unlocked root profile never goes online and has no public address; it only
holds the encrypted contact vault. Each contact is bound to a dedicated,
SQLCipher-encrypted Cwtch sub-profile with its own ed25519 key and v3 onion
address, so two contacts never see the same address and cannot link the user
through it.

Contacts are added only with one-time invitation codes containing the
sub-profile address and a 32-byte random token. The invitee's HELLO carries the
token and its sub-profile's hybrid key over the Cwtch channel (end-to-end
encrypted and authenticated to both onion addresses). The first HELLO with the
correct token consumes the invitation; any later attempt from another address
is rejected and that conversation blocked. The initial root key is derived
with HKDF from the token, both onion addresses and both hybrid keys. Anyone who
obtains an unused invitation code can use it first; codes must be sent over a
trusted channel. Keys exchanged in the handshake are pinned (TOFU); the
20-digit Safety Number must still be compared out of band and is not a
signature or certificate.

Once a sub-profile is bound to its contact, its Cwtch engine is told to refuse
unknown peers; this is re-applied whenever Cwtch recreates the engine. Only an
unused invitation's sub-profile accepts unknown peers, and only to receive a
HELLO. Strangers who know an unused invitation's onion address can still
connect to it and present a wrong token (rejected and blocked). The invitee
re-sends unanswered handshake messages with exponential backoff (20 s up to
15 min) and stops after 40 attempts, so a rejected or vanished inviter is not
contacted indefinitely.

"Burn Identity" removes the contact from the vault, shuts the sub-profile down
(closing its database and removing its onion service from Tor), then
overwrites and deletes its directory: Cwtch keys, Key Mesh state and history.
Other contacts are unaffected. The contact is not notified. Overwriting is
best-effort on SSDs, journaling file systems, snapshots and backups.

## Cover traffic and traffic analysis

Optional cover traffic runs in rounds: every 5–10 seconds (interval drawn with
`crypto/rand`) each online, established contact receives exactly one Key Mesh
envelope — the oldest queued real message, or a chaff packet when none is
queued. Both go through the same seal-and-persist path and are 6144 bytes on
the wire (type hidden inside the ciphertext). Each envelope leaves at a random
offset (0–2 s, `crypto/rand`) after a fixed preparation budget, so its
dispatch time depends neither on its type nor on how long sealing took. Real
messages therefore wait up to one round. This is Vuvuzela-inspired padding
between peers, not Vuvuzela: there is no mix network, no batching across
independent servers, and no protection against a global observer correlating
endpoints and timing. A contact with an unacknowledged message receives no
chaff until the acknowledgement arrives.

Cwtch exposes message events after its own message processing. MOIRÉ filters
chaff before forwarding events to Flutter and requests deletion from Cwtch's
local history, but cannot guarantee that chaff was never persisted by Cwtch.

## Expiring messages

The UI can select no expiry, 30 seconds, or 5 minutes for new messages. The
expiry timestamp is encrypted with the message and also stored in the local
SQLCipher-backed message attributes. While a profile is open, a scheduler
deletes expired Cwtch message rows; it scans existing expiry metadata when a
profile opens, so expired rows are also removed after a later restart.

Deletion is not secure erasure. SQLCipher page reuse, filesystem snapshots,
backups, recipient copies, and screenshots may retain content. Expiry cannot
force a remote recipient to erase a copy or ensure deletion at an exact wall
clock instant. It uses sender and receiver wall clocks, so clock skew can cause
early expiry or rejection of an unreasonably distant expiry.

## Tor and network boundary

Cwtch's native Tor ACN is the transport. MOIRÉ does not fall back to direct
clearnet connections. A configured SOCKS5 proxy is an upstream proxy for the
managed Tor process, not a replacement transport.

On Tails (detected from `/etc/os-release` or the tails-shell-library) and when
`MOIRE_TOR_MODE=system` is set, MOIRÉ never starts a Tor process. It removes
any stale `torrc` (without one, Cwtch's ACN cannot launch Tor), passes no Tor
executable, probes the control port (127.0.0.1:951, onion-grater on Tails 7.x,
then 127.0.0.1:9051; `MOIRE_TOR_CONTROL_ADDR` overrides both and must be an IP
literal so no DNS query can happen) for every command it needs — `ADD_ONION`
is probed with an undecodable 3-byte key, so the probe never publishes a
service — and only then attaches. A refused command or an unreachable control
port stops start-up with an explanation (fail-closed). The one exception is
`GETINFO net/listeners/socks`: if onion-grater filters it, the in-process
control relay answers it with Tails' fixed SOCKS port 127.0.0.1:9050; it never
answers anything else and closes Cwtch's connection when no upstream control
port is reachable. Authentication is NULL (onion-grater) or the Tor cookie
when readable. The onion-grater profile installed by
`setup-tails-onion-grater.sh` uses onion-grater's real matching keys
(`apparmor-profiles` = the resolved `moire-bridge` path, which onion-grater
compares with `/proc/PID/exe` for unconfined binaries, and `users`), allows
only `ADD_ONION ED25519-V3:… Flags=DiscardPK,Detach
Port=9878,127.0.0.1:<15000–15377>`, `DEL_ONION <onion>`, `GETINFO` of
`version`, `status/circuit-established`, `status/bootstrap-phase`,
`network-liveness` and `net/listeners/socks` (rewritten to `127.0.0.1:9050`),
and `GETCONF DisableNetwork`. MOIRÉ gets no `SETCONF`, `SIGNAL` or events, so
it cannot change Tails' Tor configuration or enable its network. Tails'
firewall already lets `debian-tor` reach the local onion-service ports, so the
helper changes no firewall rule.

The header of each Key Mesh envelope (hybrid ratchet public
key, KEM ciphertext, message counters) is authenticated but not encrypted,
as in a Double Ratchet without header encryption; only the Cwtch peer sees
envelopes (they travel inside Cwtch's encrypted channel over Tor). It is
identical in form for messages and chaff, so it does not reveal the packet
type.

A Tor watchdog polls the bootstrap status every 5 seconds off the request
path. While the circuit is down, real messages are held in a RAM outbox
(also used when a contact is unreachable, since Cwtch drops such messages)
and sent in order once the connection is authenticated again; the outbox is
lost if MOIRÉ exits and its bodies are wiped when sent, burned or closed. A
lost control connection triggers a reconnect (in system mode a re-attach,
never a Tor launch). A status query that does not answer within 15 seconds
(onion-grater keeps it waiting while Tor itself restarts) also counts as Tor
down; when Tor answers again MOIRÉ re-attaches, because a restarted Tor has
lost every onion service. After any outage MOIRÉ re-creates the onion
listeners Cwtch does not restore by itself (Cwtch keeps a stale "listening"
flag for engines it shut down), and the control relay resolves the
`ADD_ONION` collision left by a detached service whose `DEL_ONION` could not
be delivered while the control port was down, by removing that service (its
ID is derived from MOIRÉ's own key) and retrying once. On shutdown, Cwtch's
`DEL_ONION` commands are sent first; if the control port hangs, the relay is
closed after 10 seconds so that stopping, Nuke Mode and Duress never block.
Envelopes are not sent during the first 8 seconds of a newly authenticated
Cwtch connection: until both sides have exchanged their protocol version,
Cwtch encodes messages in a format in which a 6144-byte envelope exceeds
tapir's 8192-byte frame, and Cwtch would drop it while reporting success.
Queued messages go out on the next watchdog tick after that.

## Panic mode, duress password and local data

The panic password is stored as a salted PBKDF2-SHA256 verifier, not as
plaintext. Matching it requests a separate UI confirmation before MOIRÉ shuts
down Cwtch/Tor and attempts to overwrite and remove files under the configured
data directory. Destructive operations require the `.moire-data` marker that
MOIRÉ writes when it creates or adopts the directory; MOIRÉ refuses to adopt a
non-empty directory containing files it did not create, the filesystem root,
or the home directory or its parents. The default directory is `moire-data/`
beside the bridge, separate from the Flutter bundle's own `data/` assets.

The duress password is checked through `access.guard`, a file present in every
data directory: when no duress password is configured its salt, verifier and
sealed block are random, so without the password a configured guard cannot be
told apart from an unconfigured one. The full PBKDF2 derivation runs on every
unlock. Entering the duress password shows nothing different from a normal
unlock: no confirmation, the same bridge response.

The decoy is built when the duress password is configured (MOIRÉ 4): a root
profile and up to two contact sub-profiles, encrypted with the duress
password and unloaded at once, so they are never part of the real session.
On disk they are encrypted profile directories like any other; their names
are sealed in the access guard (only the duress password reveals them) and
recorded in the real root profile (SQLCipher) so that configuring a new
duress password erases the previous decoy. Their history is kept by Cwtch
until the decoy is first opened, then given Cwtch's default policy, like a
real profile. At a duress unlock MOIRÉ closes every profile and drops the
real keys, renames all profiles, sub-profiles, keys, sessions, history and
verifiers (keeping only the marker, the instance lock, Tor's own state and the
UI settings) into a hidden quarantine directory on the same file system,
starts a fresh Cwtch application that loads only the pre-built decoy, and
answers — about 30 ms after the password check in tests, whatever the size
of the real data. The quarantine is then overwritten and deleted in the
background; stopping MOIRÉ and Nuke Mode wait for it, and a quarantine left by
a power loss or a killed process is destroyed at the next start-up before
anything else runs. A guard written by MOIRÉ 3.x (no pre-built decoy) falls
back to erasing first and building the decoy at unlock. Each decoy contact is a real Cwtch
sub-profile with its own onion address, a pinned hybrid key and a Key Mesh
session established and exercised through an in-memory handshake with a
simulated peer whose keys are discarded; its history envelopes went through
the ratchet and the invitation exchange leaves the same message-ID gaps as a
real one. Residual distinguishers: decoy file times date from when the
duress password was configured; Tor state older than the decoy history
(bundled-Tor mode); contacts that never come online; the absence of a panic
verifier if one existed before; and, until the background erasure finishes
(a fraction of a second to seconds, depending on the size of the real data),
a hidden `.wipe-*` directory. While the duress password is configured, the
data directory holds more encrypted profile directories than the real
session uses; without the duress password they cannot be told apart from
real ones. Duress does not protect against an adversary who imaged the disk
before it fired.

Random overwrite followed by unlink is best-effort only. It cannot guarantee
physical erasure on SSDs, copy-on-write or journaled filesystems, snapshots,
backups, or storage with remapped blocks. The Go runtime and crypto APIs do not
provide reliable zeroization of all key copies in RAM; clearing byte slices and
dropping references only reduce exposure. Passwords, message bodies handed to
Cwtch or to the UI, and the internal state of ML-KEM/X25519 objects live in
immutable strings or opaque objects that cannot be overwritten. Burn Identity,
Nuke Mode and Duress drop every reference they can and call
`debug.FreeOSMemory()` so freed pages are returned to the operating system.
The Flutter UI clears copied invitations, onion addresses and safety numbers
from the system clipboard after 20 seconds (only if the clipboard still holds
them), and hides expiring messages at their expiry time.

## Offline storage and deployment

The pinned Cwtch API integration does not provide an opaque offline mailbox
used by MOIRÉ. No storage-node confidentiality, availability, or deletion
guarantees are claimed.

Each data directory is guarded by an OS-level lock, and its Tor process uses
kernel-assigned loopback ports, a `DataDirectory` and a `PidFile` inside it.
Cwtch makes Tor exit when its controlling bridge exits; a Tor left behind by a
crash (or by a start attempt that failed after launch) is terminated on the
next start, but only if its command line references that data directory, so
a recycled PID is never signalled. This check needs `/proc` (Linux).

`build_linux.sh` builds the Linux Flutter release and places `moire-bridge`
beside the actual UI executable. The Dart client resolves the UI executable's
symbolic links before locating the bridge and data directory.

`package_tails.sh` assembles a Linux release bundle, bridge, Tor executable,
and resolved non-glibc shared libraries, after stripping any runtime data
(profiles, keys, Tor state) from the copied bundle. The target still depends on a
compatible Linux/glibc and desktop environment. Build and validate the package
on the same Tails release/architecture intended for use; a copied directory is
not proof of reproducible or hermetic execution.
