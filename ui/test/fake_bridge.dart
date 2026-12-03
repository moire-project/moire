import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// An in-memory stand-in for the `moire-bridge` process: it reads JSON-lines
/// requests from stdin and answers like the real bridge, so widget tests can
/// drive the full UI flow without Go, the bridge or Tor.
class FakeBridge implements Process {
  FakeBridge({
    List<Map<String, dynamic>>? contacts,
    List<Map<String, dynamic>>? messages,
    this.loadedProfiles = const ['root-profile'],
    this.panicOnLoad = false,
  }) : contacts = contacts ?? [],
       messages = messages ?? [] {
    stdin = IOSink(_RequestSink(this));
  }

  final List<Map<String, dynamic>> contacts;
  final List<Map<String, dynamic>> messages;

  /// File transfers answered to `list_files`.
  final List<Map<String, dynamic>> files = [];

  /// Profiles answered to `load_profiles` (a duress unlock answers exactly
  /// like a normal one, with the decoy profile).
  final List<String> loadedProfiles;

  /// Answer `load_profiles` like the panic password does.
  final bool panicOnLoad;
  final List<Map<String, dynamic>> requests = [];
  final _stdout = StreamController<List<int>>();
  final _stderr = StreamController<List<int>>();
  final _exit = Completer<int>();

  @override
  late final IOSink stdin;

  @override
  Stream<List<int>> get stdout => _stdout.stream;

  @override
  Stream<List<int>> get stderr => _stderr.stream;

  @override
  Future<int> get exitCode => _exit.future;

  @override
  int get pid => 4242;

  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    _finish();
    return true;
  }

  List<String> get operations =>
      requests.map((request) => request['operation'] as String).toList();

  void _finish() {
    if (_exit.isCompleted) return;
    _exit.complete(0);
    unawaited(_stdout.close());
    unawaited(_stderr.close());
  }

  /// Sends an asynchronous bridge event to the UI.
  void emit(Map<String, dynamic> event) {
    _stdout.add(utf8.encode('${jsonEncode(event)}\n'));
  }

  void _handle(String line) {
    final request = jsonDecode(line) as Map<String, dynamic>;
    requests.add(request);
    final response = <String, dynamic>{'id': request['id'], 'ok': true};
    switch (request['operation']) {
      case 'list_profiles':
        response['profiles'] = ['root-profile'];
      case 'load_profiles':
        if (panicOnLoad) {
          response['nuke_required'] = true;
        } else {
          response['profiles'] = loadedProfiles;
        }
      case 'open_profile':
        response['profile'] = {'id': 'root-profile', 'name': 'Tester'};
      case 'list_contacts':
        response['contacts'] = contacts;
      case 'list_messages':
        final now = DateTime.now().millisecondsSinceEpoch;
        response['messages'] = [
          for (final message in messages)
            if ((message['expires_at'] as int? ?? 0) <= 0 ||
                (message['expires_at'] as int) > now)
              message,
        ];
      case 'list_files':
        response['files'] = files;
      case 'send_file':
        final path = request['path'] as String;
        final file = {
          'id': 'out-${files.length}',
          'conversation_id': request['conversation_id'],
          'name': path.split('/').last,
          'size': 1000,
          'chunks': 1,
          'done': 0,
          'outgoing': true,
          'status': 'queued',
          'sha256': '00' * 32,
        };
        files.add(file);
        response['file'] = file;
      case 'save_file':
        response['saved_path'] = '${request['path']}/saved.bin';
        for (final file in files) {
          if (file['id'] == request['transfer_id']) file['status'] = 'saved';
        }
      case 'discard_file':
        files.removeWhere((file) => file['id'] == request['transfer_id']);
      case 'burn_identity':
        contacts.removeWhere(
          (contact) => contact['conversation_id'] == request['conversation_id'],
        );
    }
    _stdout.add(utf8.encode('${jsonEncode(response)}\n'));
  }
}

class _RequestSink implements StreamConsumer<List<int>> {
  _RequestSink(this._bridge);

  final FakeBridge _bridge;
  String _buffer = '';

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final chunk in stream) {
      _buffer += utf8.decode(chunk);
      while (_buffer.contains('\n')) {
        final index = _buffer.indexOf('\n');
        final line = _buffer.substring(0, index);
        _buffer = _buffer.substring(index + 1);
        if (line.isNotEmpty) _bridge._handle(line);
      }
    }
  }

  @override
  Future<void> close() async => _bridge._finish();
}
