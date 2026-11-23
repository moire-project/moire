# MOIRÉ desktop UI

Flutter desktop client for MOIRÉ. It starts the Go bridge (`moire-bridge`)
found beside its own executable and talks to it over JSON lines on stdin and
stdout (`lib/bridge_client.dart`). All writes to the bridge go through one
queue (`lib/line_writer.dart`), so concurrent requests never overlap a pending
flush.

`lib/main.dart` keeps every piece of UI state in its own `ValueNotifier`, so a
bridge event only rebuilds the widgets that display it; the message composer
(`lib/message_composer.dart`) is never rebuilt by background activity. Dialogs
use the navigator key, and the Tor settings dialog opens on the next frame with
cached values.

Development:

```bash
flutter pub get
flutter analyze
flutter test
```

Release builds are produced by `../build_linux.sh` (Linux) or as described in
`../bridge/README.md` (Windows). See `../README.md` for the architecture.
