import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:moire/line_writer.dart';

/// A consumer that, like a pipe to a busy child process, takes a while to
/// accept each chunk, so `IOSink.flush()` stays pending.
class _SlowConsumer implements StreamConsumer<List<int>> {
  final received = <int>[];

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final chunk in stream) {
      await Future<void>.delayed(const Duration(milliseconds: 2));
      received.addAll(chunk);
    }
  }

  @override
  Future<void> close() async {}
}

void main() {
  test('an unserialized IOSink fails on concurrent write+flush', () async {
    final sink = IOSink(_SlowConsumer());
    Future<void> rawWrite(String line) async {
      sink.writeln(line);
      await sink.flush();
    }

    Object? failure;
    try {
      await Future.wait([for (var i = 0; i < 5; i++) rawWrite('$i')]);
    } on Object catch (error) {
      failure = error;
    }
    expect(failure, isA<StateError>());
    expect(failure.toString(), contains('StreamSink is bound to a stream'));
  });

  test(
    'concurrent writes are serialized, complete, and stay ordered',
    () async {
      final consumer = _SlowConsumer();
      final writer = SerializedLineWriter(IOSink(consumer));

      final lines = [for (var i = 0; i < 50; i++) '{"id":"$i"}'];
      await Future.wait(lines.map(writer.writeLine));
      await writer.close();

      expect(
        const LineSplitter().convert(utf8.decode(consumer.received)),
        lines,
      );
    },
  );

  test('a write after close fails without breaking the writer', () async {
    final consumer = _SlowConsumer();
    final writer = SerializedLineWriter(IOSink(consumer));
    final first = writer.writeLine('first');
    final closing = writer.close();
    await expectLater(writer.writeLine('late'), throwsStateError);
    await first;
    await closing;
    expect(utf8.decode(consumer.received), 'first\n');
  });
}
