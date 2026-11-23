import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:moire/main.dart';

/// Lets the (failing, binary-less) bridge start-up finish so no async work
/// outlives the test.
Future<void> waitForStartupFailure(WidgetTester tester) async {
  final failed = find.textContaining('Unable to start the bridge');
  for (var i = 0; i < 100 && failed.evaluate().isEmpty; i++) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump(const Duration(milliseconds: 50));
  }
  expect(failed, findsOneWidget);
}

void main() {
  testWidgets('Tor settings is an inline panel, not a modal route', (
    tester,
  ) async {
    await tester.pumpWidget(const MoireApp());
    await waitForStartupFailure(tester);

    await tester.tap(find.byTooltip('Tor settings'));
    await tester.pump();

    expect(tester.takeException(), isNull);
    expect(find.text('Tor and privacy settings'), findsOneWidget);
    expect(find.byType(Dialog), findsNothing);
    expect(find.byType(AlertDialog), findsNothing);
    // No profile is open, so the panic-password fields are hidden.
    expect(find.text('Confirm panic password'), findsNothing);

    // The page stays in the tree underneath: nothing was pushed over it.
    expect(find.text('Private messaging over Tor'), findsOneWidget);
    expect(
      ModalRoute.of(tester.element(find.text('Private messaging over Tor')))
          ?.isCurrent,
      isTrue,
    );

    await tester.tap(find.text('Cancel'));
    await tester.pump();
    expect(find.text('Tor and privacy settings'), findsNothing);
    expect(find.textContaining('Unable to save Tor settings'), findsNothing);
  });

  testWidgets('Tor settings opens on the next frame, even while Tor starts', (
    tester,
  ) async {
    await tester.pumpWidget(const MoireApp());
    // Start-up is still in progress: no waiting for the bridge. The busy
    // indicator is static (an animated one repaints every frame).
    expect(find.text('Starting Cwtch and Tor...'), findsOneWidget);
    expect(find.text('Working…'), findsOneWidget);
    expect(find.byType(LinearProgressIndicator), findsNothing);

    await tester.tap(find.byTooltip('Tor settings'));
    await tester.pump(); // a single frame, zero elapsed time

    expect(tester.takeException(), isNull);
    expect(find.text('Tor and privacy settings'), findsOneWidget);

    // The settings button toggles the panel.
    await tester.tap(find.byTooltip('Tor settings'));
    await tester.pump();
    expect(find.text('Tor and privacy settings'), findsNothing);

    await waitForStartupFailure(tester);
  });

  testWidgets('settings toggle redraws on the very next frame', (tester) async {
    await tester.pumpWidget(const MoireApp());
    await waitForStartupFailure(tester);
    await tester.tap(find.byTooltip('Tor settings'));
    await tester.pump();

    expect(find.text('Paranoid cover traffic mode: off'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('cover-traffic-toggle')));
    // The state change must schedule a frame by itself (no focus change).
    expect(tester.binding.hasScheduledFrame, isTrue);
    await tester.pump();
    expect(find.text('Paranoid cover traffic mode: on'), findsOneWidget);
    expect(find.byIcon(Icons.check_box), findsOneWidget);

    // Cancel discards the draft; reopening shows the saved value again.
    await tester.tap(find.text('Cancel'));
    await tester.pump();
    await tester.tap(find.byTooltip('Tor settings'));
    await tester.pump();
    expect(find.text('Paranoid cover traffic mode: off'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pump();
  });
}
