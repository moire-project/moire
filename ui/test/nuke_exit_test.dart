import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:moire/bridge_client.dart';
import 'package:moire/main.dart';

import 'burn_identity_test.dart' show settle, waitFor;
import 'fake_bridge.dart';
import 'stage3_test.dart' show unlock;

void main() {
  setUp(() => WidgetController.hitTestWarningShouldBeFatal = true);
  tearDown(() => WidgetController.hitTestWarningShouldBeFatal = false);

  testWidgets(
    'after Nuke the UI wipes its state, closes the bridge and exits',
    (tester) async {
      final bridge = FakeBridge(panicOnLoad: true);
      var exits = 0;
      var bridgeClosedBeforeExit = false;
      await tester.pumpWidget(
        MoireApp(
          startBridge: (_) => BridgeClient.attach(bridge),
          exitApp: () async {
            exits++;
            // The bridge process was told to stop before the window closes.
            bridgeClosedBeforeExit = await bridge.exitCode
                .then((_) => true)
                .timeout(const Duration(seconds: 1), onTimeout: () => false);
          },
        ),
      );
      await waitFor(tester, find.text('MOIRÉ is running over Tor.'));
      await unlock(tester, 'panic password 1234');
      expect(find.text('Confirm data destruction'), findsOneWidget);
      await tester.tap(find.widgetWithText(FilledButton, 'Destroy all data'));
      // Closing the bridge process goes through real stream plumbing.
      for (var i = 0; i < 100 && exits == 0; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 20)),
        );
        await tester.pump(const Duration(milliseconds: 20));
      }
      await settle(tester);

      expect(bridge.operations, contains('nuke_all'));
      expect(
        bridge.requests.firstWhere(
          (r) => r['operation'] == 'nuke_all',
        )['confirm_nuke'],
        isTrue,
      );
      expect(exits, 1);
      expect(bridgeClosedBeforeExit, isTrue);
      // Nothing typed survives on screen.
      for (final field in tester.widgetList<TextField>(
        find.byType(TextField),
      )) {
        expect(field.controller?.text ?? '', isEmpty);
      }
      expect(find.textContaining('panic password'), findsNothing);
      // Nothing is sent after the nuke (no restart, no refresh).
      expect(bridge.operations.last, 'nuke_all');
    },
  );

  testWidgets('cancelling the Nuke confirmation keeps the app open', (
    tester,
  ) async {
    final bridge = FakeBridge(panicOnLoad: true);
    var exits = 0;
    await tester.pumpWidget(
      MoireApp(
        startBridge: (_) => BridgeClient.attach(bridge),
        exitApp: () async => exits++,
      ),
    );
    await waitFor(tester, find.text('MOIRÉ is running over Tor.'));
    await unlock(tester, 'panic password 1234');
    await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
    await settle(tester);
    expect(exits, 0);
    expect(bridge.operations, isNot(contains('nuke_all')));
  });
}
