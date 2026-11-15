# Flutter / Go bridge

The Flutter desktop app starts `moire-bridge.exe` on Windows or `moire-bridge`
on Linux as a child process beside its own executable. The bridge and UI
exchange one JSON object per line over stdin/stdout; no local TCP listener is
opened. Stdout is reserved for protocol responses, and passwords are never
included in responses.

The bridge exposes profile loading/creation, profile selection, contact listing
and creation, incoming contact approval, message history, and message sending.
It forwards Cwtch message, contact, and peer-state events asynchronously over
the same JSON-lines stream. Profile and chat operations are delegated to the
official Cwtch Go API; Cwtch owns profile keys, transport, and SQLCipher
storage. Opening a profile enables Cwtch peer autostart for that profile and
starts its connections immediately when Tor is already bootstrapped.

Build the Flutter app first, then place the Go bridge beside the generated
executable. From the project root:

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
The bridge resolves `data/` beside its own executable by default. Set
`MOIRE_DATA_DIR` to override it; relative values are resolved from the bridge
executable directory, so `MOIRE_DATA_DIR=./data-test2` keeps a second test
instance isolated. The Flutter app uses the same path for its Tor settings.
It requires `tor.exe` on PATH, or an explicit `MOIRE_TOR_EXECUTABLE`
environment variable. The native
Cwtch Tor ACN is configured for onion traffic only and must not be replaced by a
direct-network fallback. An optional SOCKS5 upstream is set from MOIRÉ's Tor
settings; it is passed to the managed Tor process as `Socks5Proxy`, preserving
Cwtch's own control connection and onion-service support.

## Linux build

Install Go, GCC/build-essential, Tor, and the Flutter Linux desktop dependencies
(`clang`, `cmake`, `ninja-build`, `pkg-config`, `libgtk-3-dev`, `liblzma-dev`,
and `libstdc++-12-dev`). From the project root, run:

```bash
./build_linux.sh
```

The script builds both executables and puts `moire-bridge` beside `moire` in
`ui/build/linux/x64/release/bundle/`. The Dart client resolves the symbolic link
to the actual `moire` executable before locating the bridge and data directory,
so launching via a symlink such as `/usr/local/bin/moire` still uses the bundle.
The bridge resolves `data/` beside its own executable by default. Set
`MOIRE_DATA_DIR` to override it; relative values are resolved from the bridge
executable directory. It finds `tor` on PATH, or uses the executable named by
`MOIRE_TOR_EXECUTABLE`. The optional SOCKS5
upstream is passed as `MOIRE_TOR_SOCKS5_PROXY=host:port` when the UI starts the
bridge; it is configured only for the managed Tor process and does not fall
back to direct networking.
