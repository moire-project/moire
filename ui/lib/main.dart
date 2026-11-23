import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'bridge_client.dart';
import 'message_composer.dart';

void main() {
  runApp(const MoireApp());
}

typedef _ActiveConversation = ({int id, String address});
typedef _CoverStats = ({int sent, int filtered});
typedef _SettingsResult = ({
  String proxy,
  bool coverTraffic,
  String panicPassword,
  String panicPasswordConfirmation,
});

/// Built once: [ColorScheme.fromSeed] is comparatively expensive and must not
/// run on every state change.
final ThemeData _moireTheme = ThemeData(
  brightness: Brightness.dark,
  colorScheme: ColorScheme.fromSeed(
    seedColor: const Color(0xFF9C8BFF),
    brightness: Brightness.dark,
  ),
  splashFactory: NoSplash.splashFactory,
  pageTransitionsTheme: const PageTransitionsTheme(
    builders: {
      TargetPlatform.linux: _InstantPageTransitionsBuilder(),
      TargetPlatform.windows: _InstantPageTransitionsBuilder(),
    },
  ),
  appBarTheme: const AppBarTheme(elevation: 0, scrolledUnderElevation: 0),
  cardTheme: const CardThemeData(elevation: 0, shadowColor: Colors.transparent),
  dialogTheme: const DialogThemeData(
    elevation: 0,
    shadowColor: Colors.transparent,
  ),
  snackBarTheme: const SnackBarThemeData(elevation: 0),
  useMaterial3: true,
);

class MoireApp extends StatefulWidget {
  const MoireApp({super.key});

  @override
  State<MoireApp> createState() => _MoireAppState();
}

/// The root state never calls [setState]. Every piece of mutable UI state
/// lives in its own [ValueNotifier], so a bridge event (Tor status, incoming
/// message, expiry deletion, cover-traffic stats) only rebuilds the widgets
/// that actually display that value. In particular the [MessageComposer] is
/// never rebuilt by background activity, so typing stays smooth.
class _MoireAppState extends State<MoireApp> {
  final _scaffoldMessengerKey = GlobalKey<ScaffoldMessengerState>();
  // Dialogs must use a context below MaterialApp's Navigator. The state's own
  // context sits *above* MaterialApp, so `showDialog(context: context)` made
  // `Navigator.of` / `MaterialLocalizations.of` hit their internal null-check
  // in release builds ("Null check operator used on a null value").
  final _navigatorKey = GlobalKey<NavigatorState>();
  final _nameController = TextEditingController();
  final _passwordController = TextEditingController();
  final _contactController = TextEditingController();
  final _torProxyController = TextEditingController();
  final _panicPasswordController = TextEditingController();
  final _panicPasswordConfirmController = TextEditingController();

  final _status = ValueNotifier<String>('Starting Cwtch and Tor...');
  final _busy = ValueNotifier<bool>(true);
  final _bridgeReady = ValueNotifier<bool>(false);
  final _profiles = ValueNotifier<List<String>>(const []);
  final _profile = ValueNotifier<Map<String, dynamic>?>(null);
  final _contacts = ValueNotifier<List<Map<String, dynamic>>>(const []);
  final _messages = ValueNotifier<List<Map<String, dynamic>>>(const []);
  final _activeConversation = ValueNotifier<_ActiveConversation?>(null);
  final _messageExpirySeconds = ValueNotifier<int>(0);
  final _coverEnabled = ValueNotifier<bool>(false);
  final _coverStats = ValueNotifier<_CoverStats>((sent: 0, filtered: 0));

  late final _contactsRefresh = _CoalescedTask(_refreshContacts);
  late final _messagesRefresh = _CoalescedTask(_refreshActiveMessages);

  BridgeClient? _bridge;
  StreamSubscription<Map<String, dynamic>>? _eventSubscription;
  bool _settingsOpen = false;
  bool _restartPending = false;

  /// Last known saved proxy, so the settings dialog opens without waiting on
  /// any I/O.
  String _savedProxy = '';

  int? get _activeConversationID => _activeConversation.value?.id;

  @override
  void initState() {
    super.initState();
    unawaited(_connect());
  }

  @override
  void dispose() {
    for (final controller in [
      _nameController,
      _passwordController,
      _contactController,
      _torProxyController,
      _panicPasswordController,
      _panicPasswordConfirmController,
    ]) {
      controller.dispose();
    }
    for (final notifier in <ChangeNotifier>[
      _status,
      _busy,
      _bridgeReady,
      _profiles,
      _profile,
      _contacts,
      _messages,
      _activeConversation,
      _messageExpirySeconds,
      _coverEnabled,
      _coverStats,
    ]) {
      notifier.dispose();
    }
    unawaited(_closeBridge());
    super.dispose();
  }

  void _setBridge(BridgeClient? bridge) {
    _bridge = bridge;
    _bridgeReady.value = bridge != null;
  }

  Future<void> _connect() async {
    if (!mounted) return;
    _busy.value = true;
    _status.value = 'Starting Cwtch and Tor...';

    BridgeClient? bridge;
    StreamSubscription<Map<String, dynamic>>? events;
    try {
      final socks5Proxy = await BridgeClient.readTorSocks5Proxy();
      final coverTraffic = await BridgeClient.readCoverTraffic();
      if (!mounted) return;
      _savedProxy = socks5Proxy;
      _torProxyController.text = socks5Proxy;
      bridge = await BridgeClient.start(torSocks5Proxy: socks5Proxy);
      if (!mounted) {
        await bridge.close();
        return;
      }
      final started = bridge;
      events = bridge.events.listen(
        _handleBridgeEvent,
        onDone: () => _handleBridgeExit(started),
      );
      final coverResponse = await bridge.request(
        'set_cover_traffic',
        coverTraffic: coverTraffic,
      );
      if (coverResponse['ok'] != true) {
        throw StateError(
          coverResponse['error']?.toString() ??
              'Unable to configure cover traffic.',
        );
      }
      final response = await bridge.request('list_profiles');
      final decodedProfiles = _decodeStrings(response['profiles'], 'profile');
      if (!mounted) {
        await events.cancel();
        await bridge.close();
        return;
      }
      _eventSubscription = events;
      _setBridge(bridge);
      _profiles.value = decodedProfiles;
      _coverEnabled.value = coverTraffic;
      _busy.value = false;
      _status.value = 'Cwtch is running over Tor.';
      _runPendingRestart();
    } on Object catch (error) {
      await events?.cancel();
      if (bridge != null) {
        await bridge.close();
      }
      if (!mounted) return;
      _eventSubscription = null;
      _setBridge(null);
      _busy.value = false;
      _status.value = 'Unable to start the bridge: $error';
      _runPendingRestart();
    }
  }

  /// The event stream closes when the bridge process exits. An exit we did
  /// not ask for (crash, killed process) drops back to the start screen with
  /// a Retry button instead of leaving a UI whose every action fails.
  void _handleBridgeExit(BridgeClient bridge) {
    if (!mounted || !identical(_bridge, bridge)) return;
    _eventSubscription = null;
    _setBridge(null);
    _resetSession();
    _busy.value = false;
    _status.value =
        'The Cwtch bridge stopped unexpectedly. Press Retry to '
        'restart it.';
    _showFeedback(_status.value);
  }

  Future<void> _closeBridge() async {
    await _eventSubscription?.cancel();
    _eventSubscription = null;
    final bridge = _bridge;
    _bridge = null;
    if (bridge != null) {
      await bridge.close();
    }
  }

  void _resetSession() {
    _profile.value = null;
    _contacts.value = const [];
    _messages.value = const [];
    _activeConversation.value = null;
  }

  Future<void> _restartBridge() async {
    if (!mounted) return;
    final bridge = _bridge;
    final subscription = _eventSubscription;
    _eventSubscription = null;
    _setBridge(null);
    _resetSession();
    _busy.value = true;
    _status.value = 'Restarting Cwtch with the updated Tor settings...';
    await subscription?.cancel();
    if (bridge != null) {
      await bridge.close();
    }
    if (mounted) {
      await _connect();
    }
  }

  /// Applies a changed proxy now, or right after the current start-up or
  /// action finishes, so saving never races an in-flight bridge request.
  Future<void> _applyProxyChange() async {
    if (_busy.value) {
      _restartPending = true;
      _showFeedback(
        'Settings saved. Tor will restart when the current task '
        'finishes.',
      );
      return;
    }
    await _restartBridge();
  }

  void _runPendingRestart() {
    if (!_restartPending || !mounted) return;
    _restartPending = false;
    unawaited(_restartBridge());
  }

  /// Opens immediately (no awaits before [showDialog]) with cached values.
  /// The saved proxy is re-read in the background and only replaces the
  /// field if the user has not edited it yet.
  Future<void> _showTorSettings() async {
    if (_settingsOpen) return;
    final dialogContext = _navigatorKey.currentContext;
    if (dialogContext == null || !dialogContext.mounted) return;
    _settingsOpen = true;
    final shownProxy = _savedProxy;
    _torProxyController.text = shownProxy;
    _panicPasswordController.clear();
    _panicPasswordConfirmController.clear();
    unawaited(
      BridgeClient.readTorSocks5Proxy().then((stored) {
        if (!mounted || stored == _savedProxy) return;
        _savedProxy = stored;
        if (_settingsOpen && _torProxyController.text == shownProxy) {
          _torProxyController.text = stored;
        }
      }),
    );
    try {
      final settings = await showDialog<_SettingsResult>(
        context: dialogContext,
        animationStyle: AnimationStyle.noAnimation,
        builder: (context) => _TorSettingsDialog(
          proxyController: _torProxyController,
          panicPasswordController: _panicPasswordController,
          panicPasswordConfirmController: _panicPasswordConfirmController,
          initialCoverTraffic: _coverEnabled.value,
          showPanicPassword: _profile.value != null && _bridge != null,
        ),
      );
      _settingsOpen = false;
      if (!mounted) return;
      _panicPasswordController.clear();
      _panicPasswordConfirmController.clear();
      if (settings == null) return;

      final panicPassword = settings.panicPassword;
      final panicPasswordConfirmation = settings.panicPasswordConfirmation;
      if (panicPassword.isNotEmpty || panicPasswordConfirmation.isNotEmpty) {
        if (panicPassword != panicPasswordConfirmation) {
          throw StateError('The panic passwords do not match.');
        }
        await _request('set_panic_password', password: panicPassword);
      }
      if (_coverEnabled.value != settings.coverTraffic && _bridge != null) {
        await _request(
          'set_cover_traffic',
          coverTraffic: settings.coverTraffic,
        );
      }
      final previousProxy = _savedProxy;
      await BridgeClient.saveTorSocks5Proxy(settings.proxy);
      await BridgeClient.saveCoverTraffic(settings.coverTraffic);
      if (!mounted) return;
      _savedProxy = settings.proxy;
      _coverEnabled.value = settings.coverTraffic;
      if (previousProxy != settings.proxy) {
        await _applyProxyChange();
      } else {
        _showFeedback('Settings saved.');
      }
    } on Object catch (error) {
      if (!mounted) return;
      _status.value = 'Unable to save Tor settings: $error';
      _showFeedback(_status.value);
    } finally {
      _settingsOpen = false;
    }
  }

  Future<void> _loadProfiles() async {
    await _runAction('Loading profiles...', () async {
      late final Map<String, dynamic> response;
      try {
        response = await _request(
          'load_profiles',
          password: _passwordController.text,
        );
      } finally {
        if (mounted) _passwordController.clear();
      }
      if (response['nuke_required'] == true) {
        if (await _confirmNuke()) {
          await _request('nuke_all', confirmNuke: true);
          await _restartBridge();
          if (mounted) {
            _status.value = 'Profile data has been destroyed.';
            _showFeedback(_status.value);
          }
        } else if (mounted) {
          _status.value = 'Panic mode was cancelled.';
        }
        return;
      }
      final decodedProfiles = _decodeStrings(response['profiles'], 'profile');
      if (!mounted) return;
      _profiles.value = decodedProfiles;
      _status.value = decodedProfiles.isEmpty
          ? 'No encrypted profiles were found in this directory.'
          : 'Select an encrypted profile to open.';
    });
  }

  Future<bool> _confirmNuke() async {
    final dialogContext = _navigatorKey.currentContext;
    if (!mounted || dialogContext == null || !dialogContext.mounted) {
      return false;
    }
    final confirmed = await showDialog<bool>(
      context: dialogContext,
      animationStyle: AnimationStyle.noAnimation,
      builder: (context) => AlertDialog(
        title: const Text('Confirm data destruction'),
        content: const Text(
          'Nuke Mode will stop Cwtch and delete all data in the dedicated '
          'MOIRÉ data directory, including profiles and keys. This cannot '
          'be undone. Overwriting files does not guarantee physical '
          'erasure on SSDs or in snapshots.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('Destroy all data'),
          ),
        ],
      ),
    );
    return confirmed ?? false;
  }

  Future<void> _createProfile() async {
    await _runAction('Creating encrypted profile...', () async {
      final password = _passwordController.text;
      late final Map<String, dynamic> response;
      try {
        response = await _request(
          'create_profile',
          name: _nameController.text.trim(),
          password: password,
        );
      } finally {
        if (mounted) _passwordController.clear();
      }
      final profileID = response['profile_id'];
      if (profileID is! String || profileID.isEmpty) {
        throw StateError('The bridge did not return a profile ID.');
      }
      if (!mounted) return;
      await _openProfile(profileID);
    });
  }

  Future<void> _openProfile(String profileID) async {
    final response = await _request('open_profile', profileId: profileID);
    final profile = response['profile'];
    if (profile is! Map) {
      throw StateError('The bridge did not return profile information.');
    }
    final contactsResponse = await _request('list_contacts');
    if (!mounted) return;
    _activeConversation.value = null;
    _messages.value = const [];
    _contacts.value = _decodeMaps(contactsResponse['contacts'], 'contacts');
    _profile.value = Map<String, dynamic>.from(profile);
    _status.value = 'Encrypted profile opened.';
  }

  Future<void> _openLoadedProfile(String profileID) async {
    await _runAction('Opening encrypted profile...', () async {
      await _openProfile(profileID);
    });
  }

  /// Asks for an optional local name for a contact. Returns null if the
  /// user cancelled.
  Future<String?> _promptLabel(String title, String action) async {
    final dialogContext = _navigatorKey.currentContext;
    if (dialogContext == null || !dialogContext.mounted) return null;
    final controller = TextEditingController();
    try {
      return await showDialog<String>(
        context: dialogContext,
        animationStyle: AnimationStyle.noAnimation,
        builder: (context) => AlertDialog(
          title: Text(title),
          content: SizedBox(
            width: 420,
            child: TextField(
              controller: controller,
              autofocus: true,
              decoration: const InputDecoration(
                labelText: 'Name for this contact (optional)',
                helperText: 'Stored only on this device, never sent.',
              ),
              onSubmitted: (_) =>
                  Navigator.of(context).pop(controller.text.trim()),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(context).pop(),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () =>
                  Navigator.of(context).pop(controller.text.trim()),
              child: Text(action),
            ),
          ],
        ),
      );
    } finally {
      controller.dispose();
    }
  }

  Future<void> _createInvitation() async {
    final label = await _promptLabel('New one-time invitation', 'Create');
    if (label == null || !mounted) return;
    String? code;
    await _runAction('Creating a new identity for this contact...', () async {
      final response = await _request('create_invitation', label: label);
      final invitation = response['invitation'];
      if (invitation is! String || invitation.isEmpty) {
        throw StateError('The bridge did not return an invitation.');
      }
      code = invitation;
      await _refreshContacts();
      if (mounted) _status.value = 'Invitation created.';
    });
    final created = code;
    if (created != null) await _showInvitation(created);
  }

  Future<void> _showInvitation(String code) async {
    final dialogContext = _navigatorKey.currentContext;
    if (dialogContext == null || !dialogContext.mounted) return;
    await showDialog<void>(
      context: dialogContext,
      animationStyle: AnimationStyle.noAnimation,
      builder: (context) => AlertDialog(
        title: const Text('One-time invitation'),
        content: SizedBox(
          width: 460,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Send this code to one person over a channel you trust. '
                'It works exactly once and points to a .onion address '
                'created only for this contact.',
              ),
              const SizedBox(height: 12),
              SelectableText(
                code,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
              ),
            ],
          ),
        ),
        actions: [
          TextButton.icon(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: code));
              if (context.mounted) Navigator.of(context).pop();
              _showFeedback('Invitation copied.');
            },
            icon: const Icon(Icons.copy, size: 18),
            label: const Text('Copy'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(),
            child: const Text('Done'),
          ),
        ],
      ),
    );
  }

  Future<void> _acceptInvitation() async {
    final code = _contactController.text.trim();
    if (code.isEmpty) {
      _showFeedback('Paste an invitation code first.');
      return;
    }
    final label = await _promptLabel('Accept invitation', 'Connect');
    if (label == null || !mounted) return;
    await _runAction('Creating a new identity for this contact...', () async {
      final response = await _request(
        'accept_invitation',
        invitation: code,
        label: label,
      );
      final contactID = _readInt(response['conversation_id']);
      if (contactID == null) {
        throw StateError('The bridge did not return the new contact.');
      }
      if (!mounted) return;
      _contactController.clear();
      _status.value = 'Invitation accepted. Waiting for the inviter.';
      await _refreshContacts();
      await _selectContact(contactID, label);
    });
  }

  Future<bool> _confirmBurn(String name) async {
    final dialogContext = _navigatorKey.currentContext;
    if (dialogContext == null || !dialogContext.mounted) return false;
    final confirmed = await showDialog<bool>(
      context: dialogContext,
      animationStyle: AnimationStyle.noAnimation,
      builder: (context) => AlertDialog(
        title: Text('Burn identity for $name?'),
        content: const Text(
          'This permanently deletes the .onion address you use with this '
          'contact, its keys and the whole conversation on this device. '
          'The contact can no longer reach you there. Other contacts are '
          'not affected. This cannot be undone.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('Burn identity'),
          ),
        ],
      ),
    );
    return confirmed ?? false;
  }

  Future<void> _burnIdentity(Map<String, dynamic> contact) async {
    final contactID = _readInt(contact['conversation_id']);
    if (contactID == null) return;
    if (!await _confirmBurn(_contactName(contact)) || !mounted) return;
    await _runAction('Burning identity...', () async {
      await _request('burn_identity', conversationId: contactID);
      if (!mounted) return;
      if (_activeConversationID == contactID) {
        _activeConversation.value = null;
        _messages.value = const [];
      }
      await _refreshContacts();
      _status.value = 'Identity burned.';
      _showFeedback(_status.value);
    });
  }

  Future<void> _selectContact(int conversationID, String address) async {
    if (!mounted) return;
    if (_activeConversationID != conversationID) {
      _messages.value = const [];
      _activeConversation.value = (id: conversationID, address: address);
    }
    await _refreshMessages(conversationID);
  }

  Future<void> _refreshContacts() async {
    if (_bridge == null || _profile.value == null) return;
    final response = await _request('list_contacts');
    if (!mounted) return;
    final contacts = _decodeMaps(response['contacts'], 'contacts');
    if (_sameRecords(_contacts.value, contacts)) return;
    _contacts.value = contacts;
  }

  Future<void> _refreshActiveMessages() async {
    final conversationID = _activeConversationID;
    if (conversationID == null) return;
    await _refreshMessages(conversationID);
  }

  Future<void> _refreshMessages(int conversationID) async {
    if (_bridge == null) return;
    final response = await _request(
      'list_messages',
      conversationId: conversationID,
    );
    if (!mounted || _activeConversationID != conversationID) return;
    final messages = _decodeMaps(response['messages'], 'messages');
    if (_sameRecords(_messages.value, messages)) return;
    _messages.value = messages;
  }

  Future<bool> _sendMessage(String body) async {
    final conversationID = _activeConversationID;
    if (conversationID == null || body.trim().isEmpty) return false;
    try {
      await _request(
        'send_message',
        conversationId: conversationID,
        message: body,
        expiresInSeconds: _messageExpirySeconds.value,
      );
      if (mounted && _activeConversationID == conversationID) {
        _messagesRefresh.run();
      }
      return true;
    } on Object catch (error) {
      if (mounted) {
        _status.value = 'Unable to send message: $error';
        _showFeedback(_status.value);
      }
      return false;
    }
  }

  /// Bridge events only *schedule* work. Refreshes are coalesced, so a burst
  /// of events (e.g. many messages expiring in the same tick) results in at
  /// most one in-flight and one queued request per list instead of a storm of
  /// overlapping requests and rebuilds.
  void _handleBridgeEvent(Map<String, dynamic> event) {
    if (!mounted) return;
    switch (event['event']) {
      case 'cover_stats':
        // The bridge omits zero/false fields (Go `omitempty`).
        final sent = _readInt(event['chaff_sent']) ?? 0;
        final filtered = _readInt(event['chaff_filtered']) ?? 0;
        final current = _coverStats.value;
        if (current.sent != sent || current.filtered != filtered) {
          _coverStats.value = (sent: sent, filtered: filtered);
        }
        _coverEnabled.value = event['cover_enabled'] == true;
      case 'protocol_error':
        final detail = event['error']?.toString() ?? 'protocol error';
        _status.value = 'MOIRÉ error: $detail';
        _showFeedback(_status.value);
      case 'contacts':
      case 'peer_state':
        if (_profile.value == null || _bridge == null) return;
        _contactsRefresh.run(onError: _reportRefreshError);
      case 'message':
        if (_profile.value == null || _bridge == null) return;
        _contactsRefresh.run(onError: _reportRefreshError);
        final active = _activeConversation.value;
        if (active == null) return;
        final conversationID = _readInt(event['conversation_id']);
        if (conversationID == active.id || event['peer'] == active.address) {
          _messagesRefresh.run(onError: _reportRefreshError);
        }
    }
  }

  void _reportRefreshError(Object error) {
    if (!mounted || _bridge == null) return;
    _status.value = 'Unable to update conversation: $error';
    _showFeedback(_status.value);
  }

  Future<Map<String, dynamic>> _request(
    String operation, {
    String? name,
    String? password,
    String? profileId,
    String? address,
    int? conversationId,
    String? message,
    int? expiresInSeconds,
    bool? coverTraffic,
    bool confirmNuke = false,
    String? invitation,
    String? label,
  }) async {
    final bridge = _bridge;
    if (bridge == null) {
      throw StateError('The Cwtch bridge is unavailable.');
    }
    final response = await bridge.request(
      operation,
      name: name,
      password: password,
      profileId: profileId,
      address: address,
      conversationId: conversationId,
      message: message,
      expiresInSeconds: expiresInSeconds,
      coverTraffic: coverTraffic,
      confirmNuke: confirmNuke,
      invitation: invitation,
      label: label,
    );
    if (response['ok'] != true) {
      throw StateError(
        response['error']?.toString() ?? 'The operation failed.',
      );
    }
    return response;
  }

  Future<void> _runAction(
    String progress,
    Future<void> Function() action,
  ) async {
    if (_busy.value || _bridge == null) return;
    _busy.value = true;
    _status.value = progress;
    try {
      await action();
    } on Object catch (error) {
      if (mounted) {
        _status.value = 'Error: $error';
        _showFeedback(_status.value);
      }
    } finally {
      if (mounted) {
        _busy.value = false;
        _runPendingRestart();
      }
    }
  }

  void _showFeedback(String message) {
    if (!mounted) return;
    final messenger = _scaffoldMessengerKey.currentState;
    if (messenger == null) return;
    messenger
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(message)));
  }

  List<Map<String, dynamic>> _decodeMaps(Object? value, String label) {
    if (value is! List) {
      throw StateError('The bridge did not return the $label list.');
    }
    final records = <Map<String, dynamic>>[];
    for (final item in value) {
      if (item is! Map) {
        throw StateError('The bridge returned an invalid $label record.');
      }
      records.add(Map<String, dynamic>.from(item));
    }
    return records;
  }

  List<String> _decodeStrings(Object? value, String label) {
    if (value is! List) {
      throw StateError('The bridge did not return the $label list.');
    }
    final strings = <String>[];
    for (final item in value) {
      if (item is! String || item.isEmpty) {
        throw StateError('The bridge returned an invalid $label entry.');
      }
      strings.add(item);
    }
    return strings;
  }

  bool _sameRecords(
    List<Map<String, dynamic>> current,
    List<Map<String, dynamic>> updated,
  ) {
    if (identical(current, updated)) return true;
    if (current.length != updated.length) return false;
    for (var index = 0; index < current.length; index++) {
      final currentRecord = current[index];
      final updatedRecord = updated[index];
      if (currentRecord.length != updatedRecord.length) return false;
      for (final entry in currentRecord.entries) {
        if (updatedRecord[entry.key] != entry.value) return false;
      }
    }
    return true;
  }

  static int? _readInt(Object? value) {
    if (value is int) return value;
    if (value is String) return int.tryParse(value);
    return null;
  }

  static String _contactName(Map<String, dynamic> contact) {
    final label = contact['label']?.toString() ?? '';
    if (label.isNotEmpty) return label;
    final address = contact['address']?.toString() ?? '';
    if (address.isNotEmpty) return _shortAddress(address);
    return 'Unused invitation';
  }

  static String _contactStatus(Map<String, dynamic> contact) {
    switch (contact['status']) {
      case 'invited':
        return 'Invitation not used yet · tap to show it';
      case 'connecting':
        return 'Waiting for the inviter to come online';
      case 'stalled':
        return 'No answer from the inviter · burn and ask for a new invitation';
      case 'unavailable':
        return 'Identity unavailable';
    }
    if (contact['ready'] != true) return 'Securing the session…';
    return contact['online'] == true ? 'Online' : 'Offline';
  }

  static String _shortAddress(Object? value) {
    final address = value?.toString() ?? '';
    if (address.length <= 24) return address;
    return '${address.substring(0, 12)}…${address.substring(address.length - 8)}';
  }

  static String _messageTime(Object? value) {
    if (value is! String) return '';
    final time = DateTime.tryParse(value)?.toLocal();
    if (time == null) return '';
    return '${time.hour.toString().padLeft(2, '0')}:'
        '${time.minute.toString().padLeft(2, '0')}';
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'MOIRÉ',
      navigatorKey: _navigatorKey,
      scaffoldMessengerKey: _scaffoldMessengerKey,
      themeAnimationStyle: AnimationStyle.noAnimation,
      theme: _moireTheme,
      home: Scaffold(
        appBar: AppBar(
          title: const Text('MOIRÉ'),
          actions: [
            ValueListenableBuilder<Map<String, dynamic>?>(
              valueListenable: _profile,
              builder: (context, profile, _) => profile == null
                  ? const SizedBox.shrink()
                  : IconButton(
                      tooltip: 'Switch profile',
                      onPressed: () {
                        _resetSession();
                        _status.value = 'Select an encrypted profile.';
                      },
                      icon: const Icon(Icons.person_outline),
                    ),
            ),
            IconButton(
              tooltip: 'Tor settings',
              onPressed: _showTorSettings,
              icon: const Icon(Icons.settings_outlined),
            ),
          ],
        ),
        body: ValueListenableBuilder<Map<String, dynamic>?>(
          valueListenable: _profile,
          builder: (context, profile, _) => profile == null
              ? _buildProfileScreen()
              : _buildMessagingScreen(context, profile),
        ),
      ),
    );
  }

  Widget _buildProfileScreen() {
    return ListenableBuilder(
      listenable: Listenable.merge([_status, _busy, _bridgeReady, _profiles]),
      builder: (context, _) {
        final busy = _busy.value;
        final bridgeReady = _bridgeReady.value;
        final canUseBridge = bridgeReady && !busy;
        return Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 620),
            child: ListView(
              padding: const EdgeInsets.all(32),
              shrinkWrap: true,
              children: [
                const Text(
                  'Private messaging over Tor',
                  style: TextStyle(fontSize: 24, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 12),
                Text(_status.value),
                if (!bridgeReady && !busy) ...[
                  const SizedBox(height: 12),
                  Align(
                    alignment: Alignment.centerLeft,
                    child: OutlinedButton.icon(
                      onPressed: _connect,
                      icon: const Icon(Icons.refresh),
                      label: const Text('Retry'),
                    ),
                  ),
                ],
                if (busy) ...[
                  const SizedBox(height: 20),
                  const LinearProgressIndicator(),
                ],
                const SizedBox(height: 28),
                TextField(
                  controller: _nameController,
                  textInputAction: TextInputAction.next,
                  decoration: const InputDecoration(
                    labelText: 'New profile name',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _passwordController,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: 'Profile password',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 12),
                FilledButton(
                  onPressed: canUseBridge ? _createProfile : null,
                  child: const Text('Create encrypted profile'),
                ),
                const Divider(height: 36),
                OutlinedButton(
                  onPressed: canUseBridge ? _loadProfiles : null,
                  child: const Text('Load existing profiles'),
                ),
                for (final profileID in _profiles.value)
                  Card(
                    child: ListTile(
                      title: Text(_shortAddress(profileID)),
                      subtitle: const Text('Encrypted Cwtch profile'),
                      trailing: TextButton(
                        onPressed: canUseBridge
                            ? () => _openLoadedProfile(profileID)
                            : null,
                        child: const Text('Open'),
                      ),
                    ),
                  ),
              ],
            ),
          ),
        );
      },
    );
  }

  Widget _buildMessagingScreen(
    BuildContext context,
    Map<String, dynamic> profile,
  ) {
    final theme = Theme.of(context);
    return Row(
      children: [
        SizedBox(
          width: 360,
          child: Column(
            children: [
              Card(
                margin: const EdgeInsets.fromLTRB(12, 12, 12, 8),
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        profile['name']?.toString() ?? 'MOIRÉ profile',
                        style: theme.textTheme.titleMedium,
                      ),
                      const SizedBox(height: 8),
                      Text(
                        'No public address. Each contact gets its own '
                        '.onion identity through a one-time invitation.',
                        style: theme.textTheme.bodySmall,
                      ),
                      const SizedBox(height: 8),
                      Align(
                        alignment: Alignment.centerRight,
                        child: ValueListenableBuilder<bool>(
                          valueListenable: _busy,
                          builder: (context, busy, _) => FilledButton.icon(
                            onPressed: busy ? null : _createInvitation,
                            icon: const Icon(Icons.add_link, size: 18),
                            label: const Text('New invitation'),
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 12),
                child: ValueListenableBuilder<bool>(
                  valueListenable: _busy,
                  builder: (context, busy, _) => Row(
                    children: [
                      Expanded(
                        child: TextField(
                          controller: _contactController,
                          enabled: !busy,
                          decoration: const InputDecoration(
                            labelText: 'Invitation code',
                            hintText: 'moire-invite-v1:…',
                            isDense: true,
                          ),
                          onSubmitted: (_) => _acceptInvitation(),
                        ),
                      ),
                      const SizedBox(width: 8),
                      IconButton.filled(
                        tooltip: 'Accept invitation',
                        onPressed: busy ? null : _acceptInvitation,
                        icon: const Icon(Icons.person_add_alt_1),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 8),
              ValueListenableBuilder<bool>(
                valueListenable: _coverEnabled,
                builder: (context, enabled, _) =>
                    ValueListenableBuilder<_CoverStats>(
                      valueListenable: _coverStats,
                      builder: (context, stats, _) => Padding(
                        padding: const EdgeInsets.fromLTRB(16, 0, 16, 4),
                        child: Align(
                          alignment: Alignment.centerLeft,
                          child: Text(
                            'Cover traffic ${enabled ? 'on' : 'off'} · '
                            '${stats.sent} chaff sent / '
                            '${stats.filtered} filtered',
                            style: Theme.of(context).textTheme.labelSmall,
                          ),
                        ),
                      ),
                    ),
              ),
              Expanded(child: RepaintBoundary(child: _buildContactList())),
            ],
          ),
        ),
        const VerticalDivider(width: 1),
        Expanded(
          child: ValueListenableBuilder<_ActiveConversation?>(
            valueListenable: _activeConversation,
            builder: (context, active, _) => active == null
                ? Center(
                    child: Text(
                      'Select a contact to start a conversation.',
                      style: Theme.of(context).textTheme.bodyLarge,
                    ),
                  )
                : _buildChat(active),
          ),
        ),
      ],
    );
  }

  Widget _buildContactList() {
    return ListenableBuilder(
      listenable: Listenable.merge([_contacts, _busy, _activeConversation]),
      builder: (context, _) {
        final busy = _busy.value;
        final activeID = _activeConversationID;
        final contacts = _contacts.value;
        return ListView(
          children: [
            const ListTile(
              title: Text(
                'Contacts',
                style: TextStyle(fontWeight: FontWeight.w700),
              ),
            ),
            if (contacts.isEmpty)
              const Padding(
                padding: EdgeInsets.fromLTRB(16, 0, 16, 16),
                child: Text(
                  'No contacts yet. Create an invitation or paste one '
                  'you received.',
                ),
              ),
            for (final contact in contacts)
              ListTile(
                selected: _readInt(contact['conversation_id']) == activeID,
                leading: Icon(
                  contact['status'] == 'invited'
                      ? Icons.mail_outline
                      : Icons.circle,
                  size: contact['status'] == 'invited' ? 18 : 11,
                  color: contact['online'] == true
                      ? Colors.greenAccent
                      : Colors.grey,
                ),
                title: Text(_contactName(contact)),
                subtitle: Text(_contactStatus(contact)),
                trailing: IconButton(
                  tooltip: 'Burn identity',
                  onPressed: busy ? null : () => _burnIdentity(contact),
                  icon: const Icon(Icons.local_fire_department_outlined),
                ),
                onTap: busy
                    ? null
                    : () {
                        final invitation = contact['invitation'];
                        if (contact['status'] == 'invited' &&
                            invitation is String &&
                            invitation.isNotEmpty) {
                          unawaited(_showInvitation(invitation));
                          return;
                        }
                        final id = _readInt(contact['conversation_id']);
                        if (id != null) {
                          unawaited(
                            _selectContact(
                              id,
                              _contactName(contact),
                            ).catchError(_reportRefreshError),
                          );
                        }
                      },
              ),
          ],
        );
      },
    );
  }

  Widget _buildChat(_ActiveConversation active) {
    return Column(
      children: [
        ListenableBuilder(
          listenable: Listenable.merge([_contacts, _messageExpirySeconds]),
          builder: (context, _) {
            Map<String, dynamic>? contact;
            for (final item in _contacts.value) {
              if (_readInt(item['conversation_id']) == active.id) {
                contact = item;
                break;
              }
            }
            final online = contact?['online'] == true;
            final safetyNumber = contact?['safety_number']?.toString() ?? '';
            final ownAddress = contact?['own_address']?.toString() ?? '';
            return ListTile(
              title: Text(
                contact == null ? active.address : _contactName(contact),
              ),
              subtitle: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(contact == null ? '' : _contactStatus(contact)),
                  if (ownAddress.isNotEmpty)
                    Text(
                      'Your address for this contact only: '
                      '${_shortAddress(ownAddress)}',
                    ),
                  if (safetyNumber.isNotEmpty) ...[
                    const Text('Safety number — compare out of band:'),
                    SelectableText(safetyNumber),
                  ] else
                    const Text('Safety number unavailable until key exchange.'),
                ],
              ),
              trailing: DropdownButton<int>(
                value: _messageExpirySeconds.value,
                items: const [
                  DropdownMenuItem(value: 0, child: Text('No expiry')),
                  DropdownMenuItem(value: 30, child: Text('30 sec')),
                  DropdownMenuItem(value: 300, child: Text('5 min')),
                ],
                onChanged: (value) {
                  if (value != null) _messageExpirySeconds.value = value;
                },
              ),
              leading: Icon(
                Icons.circle,
                size: 12,
                color: online ? Colors.greenAccent : Colors.grey,
              ),
            );
          },
        ),
        const Divider(height: 1),
        Expanded(
          child: RepaintBoundary(
            child: ValueListenableBuilder<List<Map<String, dynamic>>>(
              valueListenable: _messages,
              builder: (context, messages, _) {
                if (messages.isEmpty) {
                  return const Center(
                    child: Text('No messages yet. Say hello!'),
                  );
                }
                final colors = Theme.of(context).colorScheme;
                final timeStyle = Theme.of(context).textTheme.labelSmall;
                return ListView.builder(
                  padding: const EdgeInsets.all(20),
                  itemCount: messages.length,
                  itemBuilder: (context, index) {
                    final message = messages[index];
                    final isMine = message['outgoing'] == true;
                    final time = _messageTime(message['timestamp']);
                    return Align(
                      alignment: isMine
                          ? Alignment.centerRight
                          : Alignment.centerLeft,
                      child: Container(
                        constraints: const BoxConstraints(maxWidth: 620),
                        margin: const EdgeInsets.symmetric(vertical: 5),
                        padding: const EdgeInsets.symmetric(
                          horizontal: 14,
                          vertical: 10,
                        ),
                        decoration: BoxDecoration(
                          color: isMine
                              ? colors.primaryContainer
                              : colors.surfaceContainerHigh,
                          borderRadius: BorderRadius.circular(16),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.end,
                          children: [
                            SelectableText(message['body']?.toString() ?? ''),
                            if (time.isNotEmpty)
                              Padding(
                                padding: const EdgeInsets.only(top: 4),
                                child: Text(time, style: timeStyle),
                              ),
                          ],
                        ),
                      ),
                    );
                  },
                );
              },
            ),
          ),
        ),
        const Divider(height: 1),
        MessageComposer(key: ValueKey(active.id), onSend: _sendMessage),
      ],
    );
  }
}

/// Settings dialog with its own state, so toggling a switch rebuilds only the
/// dialog and no value is read through a nullable record field.
class _TorSettingsDialog extends StatefulWidget {
  const _TorSettingsDialog({
    required this.proxyController,
    required this.panicPasswordController,
    required this.panicPasswordConfirmController,
    required this.initialCoverTraffic,
    required this.showPanicPassword,
  });

  final TextEditingController proxyController;
  final TextEditingController panicPasswordController;
  final TextEditingController panicPasswordConfirmController;
  final bool initialCoverTraffic;
  final bool showPanicPassword;

  @override
  State<_TorSettingsDialog> createState() => _TorSettingsDialogState();
}

class _TorSettingsDialogState extends State<_TorSettingsDialog> {
  late bool _coverTraffic = widget.initialCoverTraffic;

  void _save() {
    Navigator.of(context).pop<_SettingsResult>((
      proxy: widget.proxyController.text.trim(),
      coverTraffic: _coverTraffic,
      panicPassword: widget.showPanicPassword
          ? widget.panicPasswordController.text
          : '',
      panicPasswordConfirmation: widget.showPanicPassword
          ? widget.panicPasswordConfirmController.text
          : '',
    ));
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Tor and privacy settings'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Optional upstream SOCKS5 proxy (host:port). '
                'Tails example: 127.0.0.1:9050. '
                'Cwtch will restart Tor through this proxy.',
              ),
              const SizedBox(height: 16),
              TextField(
                controller: widget.proxyController,
                autofocus: true,
                decoration: const InputDecoration(
                  labelText: 'SOCKS5 proxy',
                  hintText: '127.0.0.1:9050',
                ),
              ),
              const SizedBox(height: 16),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Paranoid cover traffic mode'),
                subtitle: const Text(
                  'Send encrypted chaff packets to online contacts.',
                ),
                value: _coverTraffic,
                onChanged: (enabled) => setState(() => _coverTraffic = enabled),
              ),
              if (widget.showPanicPassword) ...[
                const Divider(),
                const Text(
                  'Panic password — a separate confirmation is required '
                  'before MOIRÉ data is deleted.',
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: widget.panicPasswordController,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: 'Panic password (at least 12 characters)',
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: widget.panicPasswordConfirmController,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: 'Confirm panic password',
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(onPressed: _save, child: const Text('Save')),
      ],
    );
  }
}

/// Runs [task] at most once at a time; calls made while it is running are
/// folded into a single follow-up run.
class _CoalescedTask {
  _CoalescedTask(this._task);

  final Future<void> Function() _task;
  bool _running = false;
  bool _queued = false;

  void run({void Function(Object error)? onError}) {
    if (_running) {
      _queued = true;
      return;
    }
    unawaited(_drain(onError));
  }

  Future<void> _drain(void Function(Object error)? onError) async {
    _running = true;
    try {
      do {
        _queued = false;
        try {
          await _task();
        } on Object catch (error) {
          onError?.call(error);
        }
      } while (_queued);
    } finally {
      _running = false;
    }
  }
}

class _InstantPageTransitionsBuilder extends PageTransitionsBuilder {
  const _InstantPageTransitionsBuilder();

  @override
  Duration get transitionDuration => Duration.zero;

  @override
  Widget buildTransitions<T>(
    PageRoute<T> route,
    BuildContext context,
    Animation<double> animation,
    Animation<double> secondaryAnimation,
    Widget child,
  ) {
    return child;
  }
}
