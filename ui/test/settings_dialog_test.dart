import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:moire/main.dart';

void main() {
  testWidgets(
    'Tor settings dialog opens from the app bar and cancels cleanly',
    (tester) async {
      await tester.pumpWidget(const MoireApp());
      // The bridge binary is absent under test; let the start-up attempt fail
      // so the settings button becomes enabled.
      final failed = find.textContaining('Unable to start the bridge');
      for (var i = 0; i < 100 && failed.evaluate().isEmpty; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 50)),
        );
        await tester.pump(const Duration(milliseconds: 50));
      }
      expect(failed, findsOneWidget);

      await tester.tap(find.byTooltip('Tor settings'));
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 100)),
      );
      await tester.pump();

      expect(tester.takeException(), isNull);
      expect(find.text('Tor and privacy settings'), findsOneWidget);
      expect(find.text('Paranoid cover traffic mode'), findsOneWidget);
      // No profile is open, so the panic-password fields are hidden.
      expect(find.text('Confirm panic password'), findsNothing);

      await tester.tap(find.byType(SwitchListTile));
      await tester.pump();
      await tester.tap(find.text('Cancel'));
      await tester.pump();
      expect(find.text('Tor and privacy settings'), findsNothing);
      expect(find.textContaining('Unable to save Tor settings'), findsNothing);
    },
  );

  testWidgets('Tor settings opens on the next frame, even while Tor starts', (
    tester,
  ) async {
    await tester.pumpWidget(const MoireApp());
    // Start-up is still in progress: no waiting for the bridge.
    expect(find.text('Starting Cwtch and Tor...'), findsOneWidget);

    await tester.tap(find.byTooltip('Tor settings'));
    await tester.pump(); // a single frame, zero elapsed time

    expect(tester.takeException(), isNull);
    expect(find.text('Tor and privacy settings'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pump();
    expect(find.text('Tor and privacy settings'), findsNothing);

    // Let the failing start-up attempt finish so no timers leak.
    final failed = find.textContaining('Unable to start the bridge');
    for (var i = 0; i < 100 && failed.evaluate().isEmpty; i++) {
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 50)),
      );
      await tester.pump(const Duration(milliseconds: 50));
    }
  });
}
