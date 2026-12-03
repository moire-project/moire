import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';

import 'line_writer.dart';

class BridgeClient {
  BridgeClient._(this._process)
    : _input = SerializedLineWriter(_process.stdin) {
    _process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(_handleLine, onError: _failPending);
    _process.stderr
        .transform(utf8.decoder)
        .listen(_captureStderr, onError: _failPending);
    _process.exitCode.then((code) {
      _exited = true;
      _failPending(
        StateError(
          'MOIRÉ bridge exited with code $code.'
          '${_diagnostics.isEmpty ? '' : '\n$_diagnostics'}',
        ),
      );
      if (!_events.isClosed) {
        unawaited(_events.close());
      }
    });
  }

  final Process _process;
  final SerializedLineWriter _input;
  final Map<String, Completer<Map<String, dynamic>>> _pending = {};
  final Queue<String> _expiredRequestOrder = Queue<String>();
  final Set<String> _expiredRequestIds = {};
  final StreamController<Map<String, dynamic>> _events =
      StreamController<Map<String, dynamic>>.broadcast();
  int _nextId = 0;
  bool _closed = false;
  bool _exited = false;
  String _diagnostics = '';

  Stream<Map<String, dynamic>> get events => _events.stream;

  /// Wraps an already running bridge process (used by tests with a fake
  /// process that speaks the bridge protocol).
  static Future<BridgeClient> attach(Process process) async {
    final client = BridgeClient._(process);
    try {
      final response = await client.request('list_profiles');
      if (response['ok'] != true) {
        throw StateError(
          response['error']?.toString() ?? 'MOIRÉ bridge failed to start.',
        );
      }
      return client;
    } on Object {
      await client.close();
      rethrow;
    }
  }

  static Future<BridgeClient> start({String torSocks5Proxy = ''}) async {
    if (!Platform.isWindows && !Platform.isLinux) {
      throw UnsupportedError(
        'The MOIRÉ bridge is supported on Windows and Linux.',
      );
    }
    final executableDirectory = File(_resolvedExecutablePath).parent.path;
    final environment = Map<String, String>.from(Platform.environment);
    // Hand the bridge the exact directory this UI resolved, so both sides
    // agree even when MOIRE_DATA_DIR was given as a relative path.
    if (_configuredDataDirectory != null) {
      environment['MOIRE_DATA_DIR'] = _dataDirectory;
    }
    if (torSocks5Proxy.isEmpty) {
      environment.remove('MOIRE_TOR_SOCKS5_PROXY');
    } else {
      environment['MOIRE_TOR_SOCKS5_PROXY'] = torSocks5Proxy;
    }
    final bridgePath = [
      executableDirectory,
      Platform.isWindows ? 'moire-bridge.exe' : 'moire-bridge',
    ].join(Platform.pathSeparator);
    final process = await Process.start(
      bridgePath,
      const [],
      workingDirectory: executableDirectory,
      environment: environment,
      includeParentEnvironment: false,
      runInShell: false,
    );
    return attach(process);
  }

  /// Returns the saved upstream SOCKS5 proxy. When none was saved, the
  /// launcher's MOIRE_TOR_SOCKS5_PROXY default is used (the Tails launcher sets
  /// 127.0.0.1:9050, without which MOIRÉ's Tor cannot reach the network on
  /// Tails). Never throws.
  static Future<String> readTorSocks5Proxy() async {
    final saved = await _readSetting('tor-socks5-proxy');
    if (saved != null) return saved;
    return (Platform.environment['MOIRE_TOR_SOCKS5_PROXY'] ?? '').trim();
  }

  /// Reads one settings file from the data directory, falling back to the
  /// MOIRÉ 2.x location (`<bundle>/data`) until the bridge has migrated it.
  /// Returns null when the setting does not exist or cannot be read.
  static Future<String?> _readSetting(String name) async {
    final candidates = [
      _dataDirectory,
      if (_configuredDataDirectory == null) _legacyDataDirectory,
    ];
    for (final directory in candidates) {
      try {
        final file = File([directory, name].join(Platform.pathSeparator));
        if (await file.exists()) return (await file.readAsString()).trim();
      } on Object {
        return null;
      }
    }
    return null;
  }

  static Future<void> saveTorSocks5Proxy(String proxy) async {
    final file = _torSettingsFile;
    final value = proxy.trim();
    if (value.isEmpty) {
      if (await file.exists()) {
        await file.delete();
      }
      return;
    }
    await file.parent.create(recursive: true);
    await file.writeAsString('$value\n', flush: true);
  }

  /// Returns the saved cover-traffic flag, defaulting to false. Never throws.
  static Future<bool> readCoverTraffic() async {
    return await _readSetting('cover-traffic') == 'true';
  }

  static Future<void> saveCoverTraffic(bool enabled) async {
    final file = _coverTrafficSettingsFile;
    await file.parent.create(recursive: true);
    await file.writeAsString('$enabled\n', flush: true);
  }

  Future<Map<String, dynamic>> request(
    String operation, {
    String? name,
    String? password,
    String? profileId,
    String? address,
    int? conversationId,
    String? message,
    int? expiresInSeconds,
    bool? coverTraffic,
    bool confirmNuke = false,
    String? invitation,
    String? label,
    List<String>? decoyContacts,
    String? path,
    String? transferId,
  }) async {
    if (_closed || _exited) {
      throw StateError(
        'MOIRÉ bridge is closed.'
        '${_diagnostics.isEmpty ? '' : '\n$_diagnostics'}',
      );
    }
    final id = '${_nextId++}';
    final completer = Completer<Map<String, dynamic>>();
    _pending[id] = completer;
    final request = <String, Object?>{
      'id': id,
      'operation': operation,
      if (name != null) 'name': name,
      if (password != null) 'password': password,
      if (profileId != null) 'profile_id': profileId,
      if (address != null) 'address': address,
      if (conversationId != null) 'conversation_id': conversationId,
      if (message != null) 'message': message,
      if (expiresInSeconds != null) 'expires_in_seconds': expiresInSeconds,
      if (coverTraffic != null) 'cover_traffic': coverTraffic,
      if (confirmNuke) 'confirm_nuke': true,
      if (invitation != null) 'invitation': invitation,
      if (label != null) 'label': label,
      if (decoyContacts != null) 'decoy_contacts': decoyContacts,
      if (path != null) 'path': path,
      if (transferId != null) 'transfer_id': transferId,
    };

    try {
      await _input.writeLine(jsonEncode(request));
      return await completer.future.timeout(const Duration(seconds: 60));
    } on TimeoutException {
      _rememberExpiredRequest(id);
      rethrow;
    } finally {
      _pending.remove(id);
    }
  }

  Future<void> close() async {
    if (_closed) {
      return;
    }
    _closed = true;
    await _input.close();
    try {
      await _process.exitCode.timeout(const Duration(seconds: 15));
    } on TimeoutException {
      _process.kill();
      await _process.exitCode;
    }
  }

  void _handleLine(String line) {
    try {
      final decoded = jsonDecode(line);
      if (decoded is! Map<String, dynamic>) {
        throw const FormatException('Invalid MOIRÉ bridge response.');
      }
      if (decoded['event'] is String) {
        _events.add(decoded);
        return;
      }
      final id = decoded['id'];
      if (id is! String) {
        throw const FormatException('Invalid MOIRÉ bridge response.');
      }
      final completer = _pending.remove(id);
      if (completer == null) {
        if (_expiredRequestIds.remove(id)) {
          _expiredRequestOrder.remove(id);
          return;
        }
        throw FormatException('Unexpected MOIRÉ bridge response ID: $id');
      }
      completer.complete(decoded);
    } on Object catch (error, stackTrace) {
      _failPending(error, stackTrace);
    }
  }

  void _captureStderr(String chunk) {
    _diagnostics += chunk;
    if (_diagnostics.length > 8192) {
      _diagnostics = _diagnostics.substring(_diagnostics.length - 8192);
    }
  }

  void _rememberExpiredRequest(String id) {
    _expiredRequestIds.add(id);
    _expiredRequestOrder.addLast(id);
    if (_expiredRequestOrder.length > 256) {
      _expiredRequestIds.remove(_expiredRequestOrder.removeFirst());
    }
  }

  void _failPending(Object error, [StackTrace? stackTrace]) {
    for (final completer in _pending.values) {
      if (!completer.isCompleted) {
        completer.completeError(error, stackTrace);
      }
    }
    _pending.clear();
  }

  static File get _torSettingsFile {
    return File(
      [_dataDirectory, 'tor-socks5-proxy'].join(Platform.pathSeparator),
    );
  }

  static File get _coverTrafficSettingsFile {
    return File([_dataDirectory, 'cover-traffic'].join(Platform.pathSeparator));
  }

  static String? get _configuredDataDirectory {
    final configured = Platform.environment['MOIRE_DATA_DIR'];
    if (configured == null || configured.isEmpty) return null;
    return configured;
  }

  /// Resolved once: the settings dialog must never touch the filesystem
  /// synchronously on the UI thread.
  static final String _dataDirectory = _resolveDataDirectory();

  static String _resolveDataDirectory() {
    final executableDirectory = File(_resolvedExecutablePath).parent.path;
    final configured = _configuredDataDirectory;
    if (configured == null) {
      // Not "data": that directory holds the Flutter engine assets.
      return [executableDirectory, 'moire-data'].join(Platform.pathSeparator);
    }

    final isAbsolute =
        configured.startsWith(Platform.pathSeparator) ||
        (Platform.isWindows && RegExp(r'^[A-Za-z]:[\\/]').hasMatch(configured));
    final path = isAbsolute
        ? configured
        : [executableDirectory, configured].join(Platform.pathSeparator);
    return Directory(path).absolute.path;
  }

  static String get _legacyDataDirectory => [
    File(_resolvedExecutablePath).parent.path,
    'data',
  ].join(Platform.pathSeparator);

  static final String _resolvedExecutablePath = _resolveExecutablePath();

  static String _resolveExecutablePath() {
    try {
      return File(Platform.resolvedExecutable).resolveSymbolicLinksSync();
    } on FileSystemException {
      return Platform.resolvedExecutable;
    }
  }
}
