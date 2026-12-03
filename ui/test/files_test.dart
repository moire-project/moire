import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'burn_identity_test.dart' show settle;
import 'fake_bridge.dart';
import 'stage3_test.dart' show chatContact, openChat;

void main() {
  setUp(() => WidgetController.hitTestWarningShouldBeFatal = true);
  tearDown(() => WidgetController.hitTestWarningShouldBeFatal = false);

  testWidgets('attach sends a file path, never file bytes, over the bridge', (
    tester,
  ) async {
    final bridge = FakeBridge(contacts: [chatContact()]);
    await openChat(tester, bridge);

    await tester.tap(find.byKey(const ValueKey('attach-file')));
    await settle(tester);
    expect(find.text('Send an encrypted file'), findsOneWidget);
    await tester.enterText(
      find.byKey(const ValueKey('path-field')),
      '/home/amnesia/Persistent/track.gpx',
    );
    await tester.tap(find.byKey(const ValueKey('path-confirm')));
    await settle(tester);

    final request = bridge.requests.lastWhere(
      (request) => request['operation'] == 'send_file',
    );
    expect(request['conversation_id'], 1);
    expect(request['path'], '/home/amnesia/Persistent/track.gpx');
    expect(request.keys, isNot(contains('message')));
    expect(find.textContaining('track.gpx'), findsWidgets);
    expect(find.textContaining('queued'), findsWidgets);
  });

  testWidgets('cancelling the attach panel sends nothing', (tester) async {
    final bridge = FakeBridge(contacts: [chatContact()]);
    await openChat(tester, bridge);
    await tester.tap(find.byKey(const ValueKey('attach-file')));
    await settle(tester);
    await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
    await settle(tester);
    expect(bridge.operations, isNot(contains('send_file')));
  });

  testWidgets('a verified incoming file can be saved or discarded', (
    tester,
  ) async {
    final bridge = FakeBridge(contacts: [chatContact()]);
    bridge.files.addAll([
      {
        'id': 'in-1',
        'conversation_id': 1,
        'name': 'map.pdf',
        'size': 2048,
        'chunks': 1,
        'done': 1,
        'outgoing': false,
        'status': 'ready',
        'sha256': 'ab' * 32,
      },
      {
        'id': 'in-2',
        'conversation_id': 1,
        'name': 'broken.zip',
        'size': 4096,
        'chunks': 2,
        'done': 2,
        'outgoing': false,
        'status': 'failed',
        'error': 'file transfer failed its SHA-256 check',
        'sha256': 'cd' * 32,
      },
    ]);
    await openChat(tester, bridge);
    expect(find.textContaining('SHA-256 verified'), findsOneWidget);
    // A failed file offers no Save button.
    expect(find.byKey(const ValueKey('save-file-in-2')), findsNothing);
    expect(find.textContaining('failed'), findsWidgets);

    await tester.tap(find.byKey(const ValueKey('save-file-in-1')));
    await settle(tester);
    await tester.enterText(
      find.byKey(const ValueKey('path-field')),
      '/home/amnesia/Persistent',
    );
    await tester.tap(find.byKey(const ValueKey('path-confirm')));
    await settle(tester);
    final save = bridge.requests.lastWhere(
      (request) => request['operation'] == 'save_file',
    );
    expect(save['transfer_id'], 'in-1');
    expect(save['path'], '/home/amnesia/Persistent');
    expect(find.textContaining('Saved to'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('discard-file-in-2')));
    await settle(tester);
    expect(
      bridge.requests.any(
        (request) =>
            request['operation'] == 'discard_file' &&
            request['transfer_id'] == 'in-2',
      ),
      isTrue,
    );
    expect(find.textContaining('broken.zip'), findsNothing);
  });

  testWidgets('a file event refreshes the transfers of the open chat', (
    tester,
  ) async {
    final bridge = FakeBridge(contacts: [chatContact()]);
    await openChat(tester, bridge);
    expect(find.textContaining('notes.txt'), findsNothing);
    bridge.files.add({
      'id': 'in-3',
      'conversation_id': 1,
      'name': 'notes.txt',
      'size': 10,
      'chunks': 4,
      'done': 2,
      'outgoing': false,
      'status': 'receiving',
      'sha256': 'ef' * 32,
    });
    bridge.emit({'event': 'file', 'conversation_id': 1});
    await settle(tester);
    expect(find.textContaining('receiving 50%'), findsOneWidget);
  });
}
