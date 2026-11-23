import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:moire/bridge_client.dart';
import 'package:moire/main.dart';

import 'fake_bridge.dart';

Future<void> settle(WidgetTester tester) async {
  for (var i = 0; i < 20; i++) {
    await tester.pump(const Duration(milliseconds: 10));
  }
}

/// Start-up reads the settings files (real I/O) before the bridge starts.
Future<void> waitFor(WidgetTester tester, Finder finder) async {
  for (var i = 0; i < 100 && finder.evaluate().isEmpty; i++) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 20)),
    );
    await tester.pump(const Duration(milliseconds: 20));
  }
  expect(finder, findsOneWidget);
}

Map<String, dynamic> contact(int id, String label) => {
  'conversation_id': id,
  'label': label,
  'address': 'a' * 56,
  'status': 'active',
  'accepted': true,
  'ready': true,
  'online': true,
  'state': 'Authenticated',
};

Future<FakeBridge> openMessagingScreen(WidgetTester tester) async {
  final bridge = FakeBridge(contacts: [contact(1, 'Bob'), contact(2, 'Dave')]);
  await tester.pumpWidget(
    MoireApp(startBridge: (_) => BridgeClient.attach(bridge)),
  );
  await waitFor(tester, find.text('Cwtch is running over Tor.'));
  final open = find.widgetWithText(TextButton, 'Open');
  await tester.scrollUntilVisible(
    open,
    100,
    scrollable: find
        .descendant(
          of: find.byType(ListView),
          matching: find.byType(Scrollable),
        )
        .first,
  );
  await tester.ensureVisible(open);
  await tester.pump();
  await tester.tap(open);
  await settle(tester);
  await tester.scrollUntilVisible(
    find.text('Dave'),
    100,
    scrollable: find
        .descendant(
          of: find.byType(CustomScrollView),
          matching: find.byType(Scrollable),
        )
        .first,
  );
  await tester.ensureVisible(find.text('Dave'));
  await tester.pump();
  expect(find.text('Bob'), findsOneWidget);
  expect(find.text('Dave'), findsOneWidget);
  return bridge;
}

void main() {
  // Every tap must land on a widget that can really receive it.
  setUp(() => WidgetController.hitTestWarningShouldBeFatal = true);
  tearDown(() => WidgetController.hitTestWarningShouldBeFatal = false);

  testWidgets('the flame icon opens the inline confirmation immediately', (
    tester,
  ) async {
    final bridge = await openMessagingScreen(tester);
    final before = bridge.requests.length;

    await tester.tap(find.byTooltip('Burn identity').first);
    await tester.pump(); // one frame

    expect(find.text('Burn identity for Bob?'), findsOneWidget);
    expect(find.byType(Dialog), findsNothing);
    // The tap went to the icon, not to the contact row behind it.
    expect(bridge.requests.length, before);

    await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
    await settle(tester);
    expect(find.text('Burn identity for Bob?'), findsNothing);
    expect(find.text('Bob'), findsOneWidget);
    expect(bridge.operations, isNot(contains('burn_identity')));
  });

  testWidgets('confirming burns the contact in the backend and the UI', (
    tester,
  ) async {
    final bridge = await openMessagingScreen(tester);

    await tester.tap(find.byTooltip('Burn identity').first);
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Burn identity'));
    await settle(tester);

    final burn = bridge.requests.where(
      (request) => request['operation'] == 'burn_identity',
    );
    expect(burn, hasLength(1));
    expect(burn.single['conversation_id'], 1);
    expect(find.text('Bob'), findsNothing);
    expect(find.text('Dave'), findsOneWidget);
    expect(find.text('Identity burned.'), findsOneWidget);
    expect(find.text('Burn identity for Bob?'), findsNothing);
  });

  testWidgets(
    'a small window with an open panel never hides the burn buttons',
    (tester) async {
      tester.view.physicalSize = const Size(640, 420);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final bridge = await openMessagingScreen(tester);

      // Open a panel (as after "New invitation") and the notice bar.
      await tester.tap(find.text('Bob'));
      await settle(tester);
      await tester.tap(find.byTooltip('Tor settings'));
      await tester.pump();
      expect(find.text('Tor and privacy settings'), findsOneWidget);
      expect(tester.takeException(), isNull); // no RenderFlex overflow

      await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
      await tester.pump();
      final burnButtons = find.byTooltip('Burn identity');
      expect(burnButtons, findsNWidgets(2));
      await tester.ensureVisible(burnButtons.last);
      await tester.tap(burnButtons.last);
      await tester.pump();
      expect(find.text('Burn identity for Dave?'), findsOneWidget);
      await tester.tap(find.widgetWithText(FilledButton, 'Burn identity'));
      await settle(tester);
      expect(bridge.requests.last['operation'], 'list_contacts');
      expect(
        bridge.requests.any(
          (request) =>
              request['operation'] == 'burn_identity' &&
              request['conversation_id'] == 2,
        ),
        isTrue,
      );
      expect(find.text('Dave'), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );
}
