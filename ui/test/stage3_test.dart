import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:moire/bridge_client.dart';
import 'package:moire/main.dart';

import 'burn_identity_test.dart' show contact, settle, waitFor;
import 'fake_bridge.dart';

Future<FakeBridge> startApp(WidgetTester tester, FakeBridge bridge) async {
  await tester.pumpWidget(
    MoireApp(startBridge: (_) => BridgeClient.attach(bridge)),
  );
  await waitFor(tester, find.text('MOIRÉ is running over Tor.'));
  return bridge;
}

Future<void> unlock(WidgetTester tester, String password) async {
  await tester.enterText(
    find.widgetWithText(TextField, 'Profile password'),
    password,
  );
  final load = find.widgetWithText(OutlinedButton, 'Load existing profiles');
  await tester.scrollUntilVisible(
    load,
    100,
    scrollable: find
        .descendant(
          of: find.byType(ListView),
          matching: find.byType(Scrollable),
        )
        .first,
  );
  await tester.pump();
  await tester.tap(load);
  await settle(tester);
}

Map<String, dynamic> chatContact() => {
  ...contact(1, 'Bob'),
  'own_address': 'b' * 56,
  'safety_number': '12345 67890 12345 67890',
};

/// Records the system clipboard of the test platform.
class FakeClipboard {
  FakeClipboard(WidgetTester tester) {
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        switch (call.method) {
          case 'Clipboard.setData':
            text = (call.arguments as Map)['text'] as String?;
            writes++;
            return null;
          case 'Clipboard.getData':
            return {'text': text};
        }
        return null;
      },
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        null,
      ),
    );
  }

  String? text;
  int writes = 0;
}

Future<void> openChat(WidgetTester tester, FakeBridge bridge) async {
  await startApp(tester, bridge);
  await unlock(tester, 'correct horse battery');
  await tester.scrollUntilVisible(
    find.text('Bob'),
    100,
    scrollable: find
        .descendant(
          of: find.byType(CustomScrollView),
          matching: find.byType(Scrollable),
        )
        .first,
  );
  await tester.pump();
  await tester.tap(find.text('Bob'));
  await settle(tester);
}

void main() {
  // Every tap must land on a widget that can really receive it.
  setUp(() => WidgetController.hitTestWarningShouldBeFatal = true);
  tearDown(() => WidgetController.hitTestWarningShouldBeFatal = false);

  testWidgets('no user-visible Cwtch branding on start-up', (tester) async {
    await startApp(tester, FakeBridge());
    expect(find.textContaining('Cwtch'), findsNothing);
  });

  testWidgets('a single unlocked profile opens directly, as a decoy does', (
    tester,
  ) async {
    final bridge = await startApp(
      tester,
      FakeBridge(
        loadedProfiles: ['decoy-root'],
        contacts: [contact(1, 'Mama')],
      ),
    );
    await unlock(tester, 'duress password 1234');
    expect(bridge.operations, contains('open_profile'));
    expect(bridge.requests.last['operation'], 'list_contacts');
    expect(find.text('Mama'), findsOneWidget);
    expect(find.text('Confirm data destruction'), findsNothing);
    expect(find.textContaining('Nuke'), findsNothing);
  });

  testWidgets('the panic password still asks before destroying data', (
    tester,
  ) async {
    final bridge = await startApp(tester, FakeBridge(panicOnLoad: true));
    await unlock(tester, 'panic password 1234');
    expect(find.text('Confirm data destruction'), findsOneWidget);
    expect(find.textContaining('Nuke Mode will stop MOIRÉ'), findsOneWidget);
    expect(find.textContaining('Cwtch'), findsNothing);
    await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
    await settle(tester);
    expect(bridge.operations, isNot(contains('nuke_all')));
  });

  testWidgets('copied safety numbers and addresses leave the clipboard', (
    tester,
  ) async {
    final clipboard = FakeClipboard(tester);
    await openChat(tester, FakeBridge(contacts: [chatContact()]));

    await tester.ensureVisible(
      find.byKey(const ValueKey('copy-safety-number')),
    );
    await tester.pump();
    await tester.tap(find.byKey(const ValueKey('copy-safety-number')));
    await settle(tester);
    expect(clipboard.text, '12345 67890 12345 67890');
    await tester.pump(clipboardClearDelay - const Duration(seconds: 1));
    expect(clipboard.text, '12345 67890 12345 67890');
    await tester.pump(const Duration(seconds: 2));
    await settle(tester);
    expect(clipboard.text, '');

    await tester.ensureVisible(find.byKey(const ValueKey('copy-own-address')));
    await tester.pump();
    await tester.tap(find.byKey(const ValueKey('copy-own-address')));
    await settle(tester);
    expect(clipboard.text, 'b' * 56);
    // Something else copied meanwhile is never erased.
    clipboard.text = 'unrelated';
    await tester.pump(clipboardClearDelay + const Duration(seconds: 1));
    await settle(tester);
    expect(clipboard.text, 'unrelated');
  });

  testWidgets('the invitation panel copies through the auto-clearing path', (
    tester,
  ) async {
    final clipboard = FakeClipboard(tester);
    await startApp(
      tester,
      FakeBridge(
        contacts: [
          {
            'conversation_id': 3,
            'status': 'invited',
            'invitation': 'moire-invite-v1:abc.def',
          },
        ],
      ),
    );
    await unlock(tester, 'correct horse battery');
    await tester.tap(find.text('Unused invitation'));
    await settle(tester);
    expect(find.byType(SelectableText), findsNothing);
    await tester.tap(find.widgetWithText(TextButton, 'Copy'));
    await settle(tester);
    expect(clipboard.text, 'moire-invite-v1:abc.def');
    await tester.pump(clipboardClearDelay + const Duration(seconds: 1));
    await settle(tester);
    expect(clipboard.text, '');
  });

  testWidgets('queued messages and Tor outages are shown', (tester) async {
    final bridge = FakeBridge(
      contacts: [chatContact()],
      messages: [
        {
          'id': -1,
          'body': 'waiting for Tor',
          'author': 'b' * 56,
          'outgoing': true,
          'timestamp': DateTime.now().toUtc().toIso8601String(),
          'pending': true,
        },
      ],
    );
    await openChat(tester, bridge);
    expect(find.text('waiting for Tor'), findsOneWidget);
    expect(find.textContaining('queued'), findsOneWidget);

    bridge.emit({'event': 'tor_status', 'state': 'online'});
    await settle(tester);
    expect(find.text('Tor connected'), findsOneWidget);
    bridge.emit({'event': 'tor_status', 'state': 'offline'});
    await settle(tester);
    expect(find.text('Tor reconnecting · messages are queued'), findsOneWidget);
    expect(find.textContaining('Tor connection lost'), findsOneWidget);
  });

  testWidgets('expired messages disappear without waiting for the bridge', (
    tester,
  ) async {
    final bridge = FakeBridge(
      contacts: [chatContact()],
      messages: [
        {
          'id': 7,
          'body': 'self-destructing',
          'author': 'a' * 56,
          'outgoing': false,
          'timestamp': DateTime.now().toUtc().toIso8601String(),
          'expires_at': DateTime.now().millisecondsSinceEpoch - 1,
        },
      ],
    );
    await openChat(tester, bridge);
    await tester.pump(const Duration(milliseconds: 50));
    await settle(tester);
    expect(find.text('self-destructing'), findsNothing);
  });

  testWidgets('settings configure the duress password and decoy', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(900, 600);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final bridge = FakeBridge(contacts: [chatContact()]);
    await startApp(tester, bridge);
    await unlock(tester, 'correct horse battery');
    await tester.tap(find.byTooltip('Tor settings'));
    await tester.pump();
    expect(tester.takeException(), isNull);
    Future<void> fill(String label, String text) async {
      final field = find.widgetWithText(TextField, label);
      await tester.ensureVisible(field);
      await tester.enterText(field, text);
    }

    await fill('Duress password (at least 12 characters)', 'duress pw 123456');
    await fill('Confirm duress password', 'duress pw 123456');
    await fill('Decoy profile name (optional)', 'Ana');
    await fill(
      'Decoy contacts, comma-separated (optional, max 2)',
      'Mama, Ion ,',
    );
    await tester.tap(find.widgetWithText(FilledButton, 'Save'));
    await settle(tester);
    final request = bridge.requests.singleWhere(
      (request) => request['operation'] == 'set_duress_password',
    );
    expect(request['password'], 'duress pw 123456');
    expect(request['name'], 'Ana');
    expect(request['decoy_contacts'], ['Mama', 'Ion']);
    expect(tester.takeException(), isNull);

    // Reopened, the security fields are empty: nothing shows what is set.
    await tester.tap(find.byTooltip('Tor settings'));
    await tester.pump();
    final duressField = tester.widget<TextField>(
      find.widgetWithText(
        TextField,
        'Duress password (at least 12 characters)',
      ),
    );
    expect(duressField.controller!.text, isEmpty);
  });

  testWidgets('the chat header stays usable in a small window', (tester) async {
    tester.view.physicalSize = const Size(640, 420);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final clipboard = FakeClipboard(tester);
    await openChat(tester, FakeBridge(contacts: [chatContact()]));
    expect(tester.takeException(), isNull); // no RenderFlex overflow
    final fiveMinutes = find.byKey(const ValueKey('expiry-300'));
    await tester.ensureVisible(fiveMinutes);
    await tester.pump();
    await tester.tap(fiveMinutes);
    await settle(tester);
    final copy = find.byKey(const ValueKey('copy-safety-number'));
    await tester.ensureVisible(copy);
    await tester.pump();
    await tester.tap(copy);
    await settle(tester);
    expect(clipboard.text, '12345 67890 12345 67890');
    expect(tester.takeException(), isNull);
    await tester.pump(clipboardClearDelay);
    await settle(tester);
  });
}
