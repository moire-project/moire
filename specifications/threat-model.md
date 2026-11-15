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

## Message encryption and identity

MOIRÉ messages use ML-KEM-768 and ephemeral X25519 to derive an AES-256-GCM
key through HKDF-SHA256. The encrypted payload is placed in a canonical JSON
envelope of exactly 2048 bytes. Cwtch transports the envelope; decrypted display
text and MOIRÉ private-key material are stored as profile attributes in
Cwtch's SQLCipher-backed storage.

The recipient's ML-KEM and X25519 identity keys are profile-scoped and long
lived. The current message envelope is not a Double Ratchet: it has no
per-conversation sending/receiving chain keys and does not provide forward
secrecy against later compromise of the recipient's long-term private key.
There is no post-compromise recovery. Do not describe the current implementation
as “Key Mesh,” “Double Ratchet,” or forward-secret.

The first peer public key is pinned (TOFU) and subsequent automatic key changes
are rejected. This does not authenticate the first key against a man-in-the-
middle. MOIRÉ displays a 20-digit Safety Number derived symmetrically from both
hybrid public keys; users must compare it through an independent channel. The
number is a comparison aid, not a signature, certificate, or automatic identity
verification.

Sending before the key response arrives triggers another Cwtch attribute
request and waits up to 15 seconds for the exchange event. If the key remains
unavailable, sending fails with a timeout rather than an immediate missing-key
error. This does not make the exchange authenticated or guarantee a key will
arrive while the contact is offline.

There is no one-time invitation handshake. Contact setup continues to use the
peer's Cwtch onion address and profile-key exchange. The profile's hybrid
private key is shared across its contacts, so deleting a conversation cannot
burn that contact's cryptographic identity while preserving other contacts.
Per-contact isolated Cwtch profiles and “Burn Identity” are not implemented.

## Cover traffic and traffic analysis

Optional cover traffic sends encrypted 2048-byte chaff packets directly to
online contacts over Cwtch/Tor, with randomized 5–10 second intervals. This is
not Vuvuzela: there is no mix network, batching across independent servers,
or protection against a global observer correlating endpoints and timing.
Peers, relays, and network observers can still learn traffic timing and
communication patterns.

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
managed Tor process, not a replacement transport. The Tails launcher sets the
upstream proxy to `127.0.0.1:9050`. Tor availability and correct Tails
configuration remain deployment assumptions; the launcher does not prove that
the local SOCKS endpoint is the intended Tor service.

## Panic mode and local data

The panic password is stored as a salted PBKDF2-SHA256 verifier, not as
plaintext. Matching it requests a separate UI confirmation before MOIRÉ shuts
down Cwtch/Tor and attempts to overwrite and remove files under the configured
dedicated data directory.

Random overwrite followed by unlink is best-effort only. It cannot guarantee
physical erasure on SSDs, copy-on-write or journaled filesystems, snapshots,
backups, or storage with remapped blocks. The Go runtime and crypto APIs do not
provide reliable zeroization of all key copies in RAM; clearing byte slices and
dropping references only reduce exposure.

## Offline storage and deployment

The pinned Cwtch API integration does not provide an opaque offline mailbox
used by MOIRÉ. No storage-node confidentiality, availability, or deletion
guarantees are claimed.

`build_linux.sh` builds the Linux Flutter release and places `moire-bridge`
beside the actual UI executable. The Dart client resolves the UI executable's
symbolic links before locating the bridge and data directory.

`package_tails.sh` assembles a Linux release bundle, bridge, Tor executable,
and resolved non-glibc shared libraries. The target still depends on a
compatible Linux/glibc and desktop environment. Build and validate the package
on the same Tails release/architecture intended for use; a copied directory is
not proof of reproducible or hermetic execution.
