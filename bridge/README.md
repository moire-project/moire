# Flutter / Go bridge

The Flutter desktop app starts `moire-bridge.exe` (Windows) or `moire-bridge`
(Linux) as a child process from the directory of its own executable. Both sides
exchange one JSON object per line over stdin/stdout; no TCP listener is opened.
Every request (`{"id": ..., "operation": ...}`) gets exactly one response with
the same `id`; asynchronous Cwtch events (`{"event": ...}`) share the stream.
The UI serializes its writes to stdin through a single queue. Passwords are
never echoed in responses.

## Operations

| Operation | Purpose |
| --- | --- |
| `list_profiles`, `create_profile`, `load_profiles`, `open_profile` | Root profiles (never online; contacts live in per-contact sub-profiles). |
| `create_invitation` (`label`) | New sub-profile and one-time invitation code. |
| `accept_invitation` (`invitation`, `label`) | New sub-profile, HELLO to the inviter. |
| `burn_identity` (`conversation_id`) | Destroy one contact's sub-profile, keys and history. |
| `list_contacts`, `list_messages`, `send_message` (`expires_in_seconds` 0/30/300) | Unified contact list and Key Mesh messaging. `conversation_id` is the MOIRÉ contact ID. |
| `set_cover_traffic`, `set_panic_password`, `nuke_all` (`confirm_nuke`) | Cover traffic and panic mode. |

Events: `contacts`, `message`, `peer_state`, `cover_stats`, `protocol_error`.

## Windows build

```powershell
Push-Location ui
flutter pub get
flutter build windows --release
Pop-Location
$env:CGO_ENABLED = "1"
$env:CC = "gcc"
go build -o .\ui\build\windows\x64\runner\Release\moire-bridge.exe .\cmd\moire-bridge
```

The Go build requires MinGW-w64 GCC on PATH for the native SQLCipher driver.
The Flutter Windows build requires Visual Studio with its C++ desktop workload.
`tor.exe` must be on PATH, or named by `MOIRE_TOR_EXECUTABLE`.

## Linux build

Run `./build_linux.sh` from the project root (see the main README for
dependencies). It puts `moire-bridge` and `start-moire.sh` beside `moire` in
`ui/build/linux/x64/release/bundle/`. The Dart client resolves symbolic links
to the real `moire` executable before locating the bridge and data directory.

## Data directory and Tor

The bridge uses `moire-data/` beside its executable, or `MOIRE_DATA_DIR`
(relative values are resolved from the executable directory). MOIRÉ 2.x data
found in the old `data/` directory is migrated on start. The directory is
marked with `.moire-data` and locked with `.moire-instance.lock`.

Cwtch's native Tor ACN is configured for onion traffic only, with
kernel-assigned loopback SOCKS/control ports, and must not be replaced by a
direct-network fallback. An optional SOCKS5 upstream
(`MOIRE_TOR_SOCKS5_PROXY=host:port`, or the UI's Tor settings) is passed to the
managed Tor process as `Socks5Proxy`, preserving Cwtch's own control connection
and onion services.
