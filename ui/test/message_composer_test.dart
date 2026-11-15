import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:moire/message_composer.dart';

void main() {
  testWidgets('typing remains independent while a send is pending', (
    tester,
  ) async {
    final sendCompleter = Completer<bool>();
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: MessageComposer(onSend: (_) => sendCompleter.future),
        ),
      ),
    );

    await tester.enterText(find.byType(TextField), 'first message');
    await tester.tap(find.byTooltip('Trimite'));
    await tester.pump();

    await tester.enterText(find.byType(TextField), 'next message');
    sendCompleter.complete(true);
    await tester.pump();
    await tester.pump();

    expect(
      tester.widget<TextField>(find.byType(TextField)).controller!.text,
      'next message',
    );
  });

  testWidgets('failed sends keep the draft', (tester) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: MessageComposer(onSend: (_) async => false)),
      ),
    );

    await tester.enterText(find.byType(TextField), 'retry this');
    await tester.tap(find.byTooltip('Trimite'));
    await tester.pump();
    await tester.pump();

    expect(
      tester.widget<TextField>(find.byType(TextField)).controller!.text,
      'retry this',
    );
  });
}
