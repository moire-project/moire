import 'dart:async';
import 'dart:io';

/// Serializes every line written to an [IOSink] through one asynchronous
/// queue.
///
/// An [IOSink] throws `Bad state: StreamSink is bound to a stream` when
/// `write`/`writeln` is called while a previous `flush()` (or `addStream`) is
/// still pending. Bridge requests, settings updates and background refreshes
/// can all fire at the same time, so each write+flush runs strictly after the
/// previous one has completed.
class SerializedLineWriter {
  SerializedLineWriter(this._sink);

  final IOSink _sink;
  Future<void> _tail = Future<void>.value();
  bool _closed = false;

  bool get isClosed => _closed;

  /// Queues [line] (a newline is appended) and completes once it has been
  /// written and flushed. A failure only fails this call; later writes still
  /// run.
  Future<void> writeLine(String line) {
    if (_closed) {
      return Future<void>.error(StateError('The bridge input is closed.'));
    }
    final done = _tail.then((_) async {
      _sink.writeln(line);
      await _sink.flush();
    });
    // Keep the chain alive even if this write fails.
    _tail = done.then<void>((_) {}, onError: (Object _) {});
    return done;
  }

  /// Rejects new writes, lets already-queued writes finish, then closes the
  /// sink. Never throws.
  Future<void> close() async {
    if (_closed) return;
    final pending = _tail;
    _closed = true;
    await pending;
    try {
      await _sink.close();
    } on Object {
      // The process already exited and the pipe is gone.
    }
  }
}
