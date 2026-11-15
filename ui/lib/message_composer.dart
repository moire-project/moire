import 'package:material_ui/material_ui.dart';

typedef MessageSendCallback = Future<bool> Function(String message);

class MessageComposer extends StatefulWidget {
  const MessageComposer({required this.onSend, super.key});

  final MessageSendCallback onSend;

  @override
  State<MessageComposer> createState() => _MessageComposerState();
}

class _MessageComposerState extends State<MessageComposer> {
  final _controller = TextEditingController();
  bool _sending = false;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _send() async {
    final message = _controller.text;
    if (_sending || message.trim().isEmpty) return;

    setState(() => _sending = true);
    try {
      final sent = await widget.onSend(message);
      if (mounted && sent && _controller.text == message) {
        _controller.clear();
      }
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return RepaintBoundary(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Row(
          children: [
            Expanded(
              child: TextField(
                controller: _controller,
                minLines: 1,
                maxLines: 5,
                decoration: const InputDecoration(
                  hintText: 'Scrie un mesaj...',
                  border: OutlineInputBorder(),
                ),
                onSubmitted: (_) => _send(),
              ),
            ),
            const SizedBox(width: 12),
            IconButton.filled(
              tooltip: 'Trimite',
              onPressed: _sending ? null : _send,
              icon: const Icon(Icons.send),
            ),
          ],
        ),
      ),
    );
  }
}
