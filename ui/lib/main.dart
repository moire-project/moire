import 'dart:async';
import 'dart:io';

import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'bridge_client.dart';
import 'message_composer.dart';

void main() {
  runApp(const MoireApp());
}

typedef _ActiveConversation = ({int id, String address});
typedef _CoverStats = ({int sent, int filtered});

/// The flat panel shown inline at the top of the page. MOIRÉ uses no modal
/// routes (no showDialog, popup menus or snack bars): on software-rendered
/// compositors such as WSLg, overlay routes could stop receiving clicks or
/// stay undrawn until the window lost and regained focus.
sealed class _Panel {
  const _Panel();
}

final class _SettingsPanel extends _Panel {
  const _SettingsPanel();
}

final class _ConfirmPanel extends _Panel {
  _ConfirmPanel({
    required this.title,
    required this.message,
    required this.action,
  });

  final String title;
  final String message;
  final String action;
  final completer = Completer<bool>();
}

final class _LabelPanel extends _Panel {
  _LabelPanel({required this.title, required this.action});

  final String title;
  final String action;
  final completer = Completer<String?>();
}

final class _InvitationPanel extends _Panel {
  const _InvitationPanel(this.code);

  final String code;
}

/// Asks for a file or folder path (sending and saving files). A plain text
/// field instead of a native file chooser: it needs no plugin and no portal,
/// and works the same on Tails, Linux desktops and WSLg.
final class _PathPanel extends _Panel {
  _PathPanel({
    required this.title,
    required this.label,
    required this.helper,
    required this.action,
  });

  final String title;
  final String label;
  final String helper;
  final String action;
  final completer = Completer<String?>();
}

/// Buttons react without state-layer animations.
const _flatButtonStyle = ButtonStyle(
  animationDuration: Duration.zero,
  splashFactory: NoSplash.splashFactory,
);

/// Built once: [ColorScheme.fromSeed] is comparatively expensive and must not
/// run on every state change.
final ThemeData _moireTheme = ThemeData(
  brightness: Brightness.dark,
  colorScheme: ColorScheme.fromSeed(
    seedColor: const Color(0xFF9C8BFF),
    brightness: Brightness.dark,
  ),
  // Cheap CPU-only rendering: no ink splashes, highlights or transitions.
  splashFactory: NoSplash.splashFactory,
  splashColor: Colors.transparent,
  highlightColor: Colors.transparent,
  pageTransitionsTheme: const PageTransitionsTheme(
    builders: {
      TargetPlatform.linux: _InstantPageTransitionsBuilder(),
      TargetPlatform.windows: _InstantPageTransitionsBuilder(),
      TargetPlatform.macOS: _InstantPageTransitionsBuilder(),
      TargetPlatform.android: _InstantPageTransitionsBuilder(),
      TargetPlatform.iOS: _InstantPageTransitionsBuilder(),
      TargetPlatform.fuchsia: _InstantPageTransitionsBuilder(),
    },
  ),
  textButtonTheme: const TextButtonThemeData(style: _flatButtonStyle),
  filledButtonTheme: const FilledButtonThemeData(style: _flatButtonStyle),
  outlinedButtonTheme: const OutlinedButtonThemeData(style: _flatButtonStyle),
  iconButtonTheme: const IconButtonThemeData(style: _flatButtonStyle),
  appBarTheme: const AppBarTheme(elevation: 0, scrolledUnderElevation: 0),
  cardTheme: const CardThemeData(elevation: 0, shadowColor: Colors.transparent),
  useMaterial3: true,
);

/// How long a copied invitation, .onion address or safety number stays in
/// the system clipboard.
const clipboardClearDelay = Duration(seconds: 20);

/// Starts the bridge; tests substitute a fake bridge process.
typedef BridgeStarter = Future<BridgeClient> Function(String torSocks5Proxy);

/// Closes the application after Nuke Mode; tests substitute a recorder.
typedef AppExit = Future<void> Function();

/// Default [AppExit]: asks the embedder to close the window, then ends the
/// process (on Linux desktops SystemNavigator.pop alone may leave it open).
Future<void> exitMoire() async {
  try {
    await SystemNavigator.pop();
  } on Object {
    // fall through to exit
  }
  exit(0);
}

class MoireApp extends StatefulWidget {
  const MoireApp({super.key, this.startBridge, this.exitApp = exitMoire});

  /// Overrides how the bridge is started (tests only). Defaults to launching
  /// `moire-bridge` beside the executable.
  final BridgeStarter? startBridge;

  /// Called right after Nuke Mode destroyed the data, once the UI state was
  /// wiped. Defaults to [exitMoire].
  final AppExit exitApp;

  @override
  State<MoireApp> createState() => _MoireAppState();
}

/// The root state never calls [setState]. Every piece of mutable UI state
/// lives in its own [ValueNotifier], so a bridge event (Tor status, incoming
/// message, expiry deletion, cover-traffic stats) only rebuilds the widgets
/// that actually display that value. In particular the [MessageComposer] is
/// never rebuilt by background activity, so typing stays smooth.
class _MoireAppState extends State<MoireApp> {
  final _nameController = TextEditingController();
  final _passwordController = TextEditingController();
  final _contactController = TextEditingController();
  final _torProxyController = TextEditingController();
  final _panicPasswordController = TextEditingController();
  final _panicPasswordConfirmController = TextEditingController();
  final _duressPasswordController = TextEditingController();
  final _duressPasswordConfirmController = TextEditingController();
  final _decoyNameController = TextEditingController();
  final _decoyContactsController = TextEditingController();
  final _labelController = TextEditingController();
  final _pathController = TextEditingController();

  final _status = ValueNotifier<String>('Starting MOIRÉ and Tor...');
  final _busy = ValueNotifier<bool>(true);
  final _bridgeReady = ValueNotifier<bool>(false);
  final _profiles = ValueNotifier<List<String>>(const []);
  final _profile = ValueNotifier<Map<String, dynamic>?>(null);
  final _contacts = ValueNotifier<List<Map<String, dynamic>>>(const []);
  final _messages = ValueNotifier<List<Map<String, dynamic>>>(const []);

  /// File transfers of the active conversation (RAM-only in the bridge).
  final _files = ValueNotifier<List<Map<String, dynamic>>>(const []);
  final _activeConversation = ValueNotifier<_ActiveConversation?>(null);
  final _messageExpirySeconds = ValueNotifier<int>(0);
  final _coverEnabled = ValueNotifier<bool>(false);
  final _coverStats = ValueNotifier<_CoverStats>((sent: 0, filtered: 0));
  final _panel = ValueNotifier<_Panel?>(null);
  final _settingsCover = ValueNotifier<bool>(false);
  final _feedback = ValueNotifier<String?>(null);

  /// Tor circuit state reported by the bridge watchdog (null = unknown).
  final _torOnline = ValueNotifier<bool?>(null);
  Timer? _feedbackTimer;

  /// Clears the system clipboard [clipboardClearDelay] after a sensitive copy
  /// (invitation, .onion address, safety number). One timer at a time.
  Timer? _clipboardTimer;
  String? _clipboardSecret;

  /// Fires when the earliest displayed expiring message expires.
  Timer? _expiryTimer;
  late final Listenable _uiState;

  late final _contactsRefresh = _CoalescedTask(_refreshContacts);
  late final _messagesRefresh = _CoalescedTask(_refreshActiveMessages);
  late final _filesRefresh = _CoalescedTask(_refreshActiveFiles);

  BridgeClient? _bridge;
  StreamSubscription<Map<String, dynamic>>? _eventSubscription;
  bool _restartPending = false;

  /// Last known saved proxy, so the settings dialog opens without waiting on
  /// any I/O.
  String _savedProxy = '';

  int? get _activeConversationID => _activeConversation.value?.id;

  @override
  void initState() {
    super.initState();
    // Every UI state change, click and key press forces a frame. Some
    // compositors (WSLg's Wayland in particular) can leave Flutter believing
    // the window is hidden, which stops normal frame scheduling until the
    // window is refocused; a forced frame is drawn regardless.
    _uiState = Listenable.merge([
      _status,
      _busy,
      _bridgeReady,
      _profiles,
      _profile,
      _contacts,
      _messages,
      _files,
      _activeConversation,
      _messageExpirySeconds,
      _coverEnabled,
      _coverStats,
      _panel,
      _settingsCover,
      _feedback,
      _torOnline,
      _pathController,
      _nameController,
      _passwordController,
      _contactController,
      _torProxyController,
      _panicPasswordController,
      _panicPasswordConfirmController,
      _duressPasswordController,
      _duressPasswordConfirmController,
      _decoyNameController,
      _decoyContactsController,
      _labelController,
    ]);
    _uiState.addListener(_forceFrame);
    _messages.addListener(_scheduleExpiry);
    HardwareKeyboard.instance.addHandler(_forceFrameOnKey);
    unawaited(_resolveFileDirectory());
    unawaited(_connect());
  }

  void _forceFrame() => SchedulerBinding.instance.scheduleForcedFrame();

  bool _forceFrameOnKey(KeyEvent event) {
    _forceFrame();
    return false; // never consume the key
  }

  @override
  void dispose() {
    _uiState.removeListener(_forceFrame);
    _messages.removeListener(_scheduleExpiry);
    HardwareKeyboard.instance.removeHandler(_forceFrameOnKey);
    _feedbackTimer?.cancel();
    _expiryTimer?.cancel();
    _clearClipboardNow();
    _dismissPanel();
    for (final controller in [
      _nameController,
      _passwordController,
      _contactController,
      _torProxyController,
      _panicPasswordController,
      _panicPasswordConfirmController,
      _duressPasswordController,
      _duressPasswordConfirmController,
      _decoyNameController,
      _decoyContactsController,
      _labelController,
      _pathController,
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
      _files,
      _activeConversation,
      _messageExpirySeconds,
      _coverEnabled,
      _coverStats,
      _panel,
      _settingsCover,
      _feedback,
      _torOnline,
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
    _status.value = 'Starting MOIRÉ and Tor...';

    BridgeClient? bridge;
    StreamSubscription<Map<String, dynamic>>? events;
    try {
      final socks5Proxy = await BridgeClient.readTorSocks5Proxy();
      final coverTraffic = await BridgeClient.readCoverTraffic();
      if (!mounted) return;
      _savedProxy = socks5Proxy;
      _torProxyController.text = socks5Proxy;
      final startBridge = widget.startBridge;
      bridge = startBridge == null
          ? await BridgeClient.start(torSocks5Proxy: socks5Proxy)
          : await startBridge(socks5Proxy);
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
      _status.value = 'MOIRÉ is running over Tor.';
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
        'The MOIRÉ bridge stopped unexpectedly. Press Retry to '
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
    _files.value = const [];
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
    _status.value = 'Restarting MOIRÉ with the updated Tor settings...';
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

  /// Shows [panel] inline, replacing (and cancelling) any open panel.
  void _openPanel(_Panel panel) {
    _dismissPanel();
    _panel.value = panel;
  }

  /// Closes the inline panel; a pending question is answered "no".
  void _dismissPanel() {
    final panel = _panel.value;
    _panel.value = null;
    switch (panel) {
      case _ConfirmPanel(:final completer) when !completer.isCompleted:
        completer.complete(false);
      case _LabelPanel(:final completer) when !completer.isCompleted:
        completer.complete(null);
      case _PathPanel(:final completer) when !completer.isCompleted:
        completer.complete(null);
      default:
        break;
    }
    if (panel is _SettingsPanel) {
      _clearSecuritySettingsFields();
    }
  }

  /// The panic and duress fields are never pre-filled and are emptied when
  /// the settings panel closes, so nothing shows whether they are set.
  void _clearSecuritySettingsFields() {
    for (final controller in [
      _panicPasswordController,
      _panicPasswordConfirmController,
      _duressPasswordController,
      _duressPasswordConfirmController,
      _decoyNameController,
      _decoyContactsController,
    ]) {
      controller.clear();
    }
  }

  void _answerConfirm(_ConfirmPanel panel, bool answer) {
    if (identical(_panel.value, panel)) _panel.value = null;
    if (!panel.completer.isCompleted) panel.completer.complete(answer);
  }

  void _answerLabel(_LabelPanel panel, String? label) {
    if (identical(_panel.value, panel)) _panel.value = null;
    if (!panel.completer.isCompleted) panel.completer.complete(label);
  }

  void _answerPath(_PathPanel panel, String? path) {
    if (identical(_panel.value, panel)) _panel.value = null;
    if (!panel.completer.isCompleted) {
      panel.completer.complete(path == null || path.isEmpty ? null : path);
    }
  }

  /// Asks for a path, pre-filled with [initial]. Null when cancelled.
  Future<String?> _promptPath({
    required String title,
    required String label,
    required String helper,
    required String action,
    required String initial,
  }) {
    _pathController.text = initial;
    final panel = _PathPanel(
      title: title,
      label: label,
      helper: helper,
      action: action,
    );
    _openPanel(panel);
    return panel.completer.future;
  }

  Future<bool> _confirm(String title, String message, String action) {
    final panel = _ConfirmPanel(title: title, message: message, action: action);
    _openPanel(panel);
    return panel.completer.future;
  }

  /// Opens the settings panel on the next frame with cached values. The saved
  /// proxy is re-read in the background and only replaces the field if the
  /// user has not edited it yet.
  void _showTorSettings() {
    if (_panel.value is _SettingsPanel) {
      _dismissPanel(); // the settings button toggles the panel
      return;
    }
    final shownProxy = _savedProxy;
    _torProxyController.text = shownProxy;
    _clearSecuritySettingsFields();
    _settingsCover.value = _coverEnabled.value;
    _openPanel(const _SettingsPanel());
    unawaited(
      BridgeClient.readTorSocks5Proxy().then((stored) {
        if (!mounted || stored == _savedProxy) return;
        _savedProxy = stored;
        if (_panel.value is _SettingsPanel &&
            _torProxyController.text == shownProxy) {
          _torProxyController.text = stored;
        }
      }),
    );
  }

  Future<void> _saveTorSettings() async {
    final proxy = _torProxyController.text.trim();
    final coverTraffic = _settingsCover.value;
    final showPanic = _profile.value != null && _bridge != null;
    final panicPassword = showPanic ? _panicPasswordController.text : '';
    final panicPasswordConfirmation = showPanic
        ? _panicPasswordConfirmController.text
        : '';
    final duressPassword = showPanic ? _duressPasswordController.text : '';
    final duressPasswordConfirmation = showPanic
        ? _duressPasswordConfirmController.text
        : '';
    final decoyName = _decoyNameController.text.trim();
    final decoyContacts = _decoyContactsController.text
        .split(',')
        .map((name) => name.trim())
        .where((name) => name.isNotEmpty)
        .toList();
    _dismissPanel();
    try {
      if (panicPassword.isNotEmpty || panicPasswordConfirmation.isNotEmpty) {
        if (panicPassword != panicPasswordConfirmation) {
          throw StateError('The panic passwords do not match.');
        }
        await _request('set_panic_password', password: panicPassword);
      }
      if (duressPassword.isNotEmpty || duressPasswordConfirmation.isNotEmpty) {
        if (duressPassword != duressPasswordConfirmation) {
          throw StateError('The duress passwords do not match.');
        }
        await _request(
          'set_duress_password',
          password: duressPassword,
          name: decoyName,
          decoyContacts: decoyContacts,
        );
      }
      if (_coverEnabled.value != coverTraffic && _bridge != null) {
        await _request('set_cover_traffic', coverTraffic: coverTraffic);
      }
      final previousProxy = _savedProxy;
      await BridgeClient.saveTorSocks5Proxy(proxy);
      await BridgeClient.saveCoverTraffic(coverTraffic);
      if (!mounted) return;
      _savedProxy = proxy;
      _coverEnabled.value = coverTraffic;
      if (previousProxy != proxy) {
        await _applyProxyChange();
      } else {
        _showFeedback('Settings saved.');
      }
    } on Object catch (error) {
      if (!mounted) return;
      _status.value = 'Unable to save Tor settings: $error';
      _showFeedback(_status.value);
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
          await _wipeAndExit();
        } else if (mounted) {
          _status.value = 'Panic mode was cancelled.';
        }
        return;
      }
      final decodedProfiles = _decodeStrings(response['profiles'], 'profile');
      if (!mounted) return;
      _profiles.value = decodedProfiles;
      if (decodedProfiles.length == 1) {
        // A single profile opens directly.
        await _openProfile(decodedProfiles.single);
        return;
      }
      _status.value = decodedProfiles.isEmpty
          ? 'No encrypted profiles were found in this directory.'
          : 'Select an encrypted profile to open.';
    });
  }

  /// After Nuke Mode: every piece of UI state that could hold a secret or a
  /// trace (fields, contacts, messages, files, profile, clipboard copies,
  /// timers) is cleared, the bridge is closed, and the window closes. Nothing
  /// is drawn in between.
  Future<void> _wipeAndExit() async {
    _feedbackTimer?.cancel();
    _expiryTimer?.cancel();
    _clearClipboardNow();
    _dismissPanel();
    for (final controller in [
      _nameController,
      _passwordController,
      _contactController,
      _torProxyController,
      _panicPasswordController,
      _panicPasswordConfirmController,
      _duressPasswordController,
      _duressPasswordConfirmController,
      _decoyNameController,
      _decoyContactsController,
      _labelController,
      _pathController,
    ]) {
      controller.clear();
    }
    _resetSession();
    _profiles.value = const [];
    _coverStats.value = (sent: 0, filtered: 0);
    _feedback.value = null;
    _status.value = '';
    _savedProxy = '';
    try {
      await _closeBridge().timeout(const Duration(seconds: 5));
    } on Object {
      // The process is about to end anyway.
    }
    await widget.exitApp();
  }

  Future<bool> _confirmNuke() => _confirm(
    'Confirm data destruction',
    'Nuke Mode will stop MOIRÉ and delete all data in the dedicated MOIRÉ '
        'data directory, including profiles and keys. This cannot be undone. '
        'Overwriting files does not guarantee physical erasure on SSDs or in '
        'snapshots.',
    'Destroy all data',
  );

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
  Future<String?> _promptLabel(String title, String action) {
    _labelController.clear();
    final panel = _LabelPanel(title: title, action: action);
    _openPanel(panel);
    return panel.completer.future;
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
    if (created != null) _showInvitation(created);
  }

  void _showInvitation(String code) => _openPanel(_InvitationPanel(code));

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

  Future<bool> _confirmBurn(String name) => _confirm(
    'Burn identity for $name?',
    'This permanently deletes the .onion address you use with this contact, '
        'its keys and the whole conversation on this device. The contact can '
        'no longer reach you there. Other contacts are not affected. This '
        'cannot be undone.',
    'Burn identity',
  );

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
        _files.value = const [];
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
      _files.value = const [];
      _activeConversation.value = (id: conversationID, address: address);
    }
    await _refreshMessages(conversationID);
    _filesRefresh.run(onError: _reportRefreshError);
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

  Future<void> _refreshActiveFiles() async {
    final conversationID = _activeConversationID;
    if (conversationID == null || _bridge == null) return;
    final response = await _request(
      'list_files',
      conversationId: conversationID,
    );
    if (!mounted || _activeConversationID != conversationID) return;
    final files = _decodeMaps(response['files'], 'files');
    if (_sameRecords(_files.value, files)) return;
    _files.value = files;
  }

  /// Where file paths start: the home folder, replaced in the background at
  /// start-up by the Tails Persistent folder when it exists, so opening a
  /// file panel never waits on I/O.
  String _fileDirectory =
      Platform.environment['HOME'] ?? Platform.environment['USERPROFILE'] ?? '';

  Future<void> _resolveFileDirectory() async {
    final home = _fileDirectory;
    if (home.isEmpty) return;
    final persistent = [home, 'Persistent'].join(Platform.pathSeparator);
    try {
      if (await Directory(persistent).exists()) _fileDirectory = persistent;
    } on Object {
      // keep the home folder
    }
  }

  Future<void> _attachFile() async {
    final conversationID = _activeConversationID;
    if (conversationID == null) return;
    final directory = _fileDirectory;
    final path = await _promptPath(
      title: 'Send an encrypted file',
      label: 'File to send',
      helper:
          'zip, pdf, png, jpg, gpx, txt or mcase, at most 10 MB. It is '
          'encrypted and sent in 6144-byte slices like every message.',
      action: 'Send file',
      initial: directory.isEmpty ? '' : '$directory${Platform.pathSeparator}',
    );
    if (path == null || !mounted) return;
    try {
      final response = await _request(
        'send_file',
        conversationId: conversationID,
        path: path,
      );
      if (!mounted) return;
      final file = response['file'];
      final name = file is Map ? file['name']?.toString() ?? 'File' : 'File';
      _showFeedback('$name is queued and will be sent encrypted.');
      _filesRefresh.run(onError: _reportRefreshError);
    } on Object catch (error) {
      if (!mounted) return;
      _status.value = 'Unable to send file: $error';
      _showFeedback(_status.value);
    }
  }

  Future<void> _saveFile(Map<String, dynamic> file) async {
    final id = file['id']?.toString() ?? '';
    if (id.isEmpty) return;
    final directory = _fileDirectory;
    final destination = await _promptPath(
      title: 'Save ${file['name'] ?? 'file'}',
      label: 'Destination folder',
      helper:
          'The SHA-256 check has passed. On Tails, only the Persistent '
          'folder survives a restart. An existing file is never overwritten.',
      action: 'Save',
      initial: directory,
    );
    if (destination == null || !mounted) return;
    try {
      final response = await _request(
        'save_file',
        transferId: id,
        path: destination,
      );
      if (!mounted) return;
      _showFeedback('Saved to ${response['saved_path'] ?? destination}.');
      _filesRefresh.run(onError: _reportRefreshError);
    } on Object catch (error) {
      if (!mounted) return;
      _status.value = 'Unable to save file: $error';
      _showFeedback(_status.value);
    }
  }

  Future<void> _discardFile(Map<String, dynamic> file) async {
    final id = file['id']?.toString() ?? '';
    if (id.isEmpty) return;
    try {
      await _request('discard_file', transferId: id);
      if (mounted) _filesRefresh.run(onError: _reportRefreshError);
    } on Object catch (error) {
      if (!mounted) return;
      _status.value = 'Unable to discard file: $error';
      _showFeedback(_status.value);
    }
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
      case 'tor_status':
        final online = event['state'] == 'online';
        final previous = _torOnline.value;
        _torOnline.value = online;
        if (previous == true && !online && _profile.value != null) {
          _showFeedback(
            'Tor connection lost. Messages are queued and will be sent when '
            'it is back.',
          );
        } else if (previous == false && online && _profile.value != null) {
          _showFeedback('Tor connection restored.');
        }
      case 'protocol_error':
        final detail = event['error']?.toString() ?? 'protocol error';
        _status.value = 'MOIRÉ error: $detail';
        _showFeedback(_status.value);
      case 'contacts':
      case 'peer_state':
        if (_profile.value == null || _bridge == null) return;
        _contactsRefresh.run(onError: _reportRefreshError);
      case 'file':
        if (_profile.value == null || _bridge == null) return;
        final fileConversation = _readInt(event['conversation_id']);
        if (fileConversation != null &&
            fileConversation == _activeConversationID) {
          _filesRefresh.run(onError: _reportRefreshError);
        }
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
    List<String>? decoyContacts,
    String? path,
    String? transferId,
  }) async {
    final bridge = _bridge;
    if (bridge == null) {
      throw StateError('The MOIRÉ bridge is unavailable.');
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
      decoyContacts: decoyContacts,
      path: path,
      transferId: transferId,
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

  /// Copies a sensitive value and erases it from the system clipboard after
  /// [clipboardClearDelay], unless something else was copied meanwhile.
  Future<void> _copySensitive(String text, String what) async {
    try {
      await Clipboard.setData(ClipboardData(text: text));
    } on Object catch (error) {
      _showFeedback('Unable to copy: $error');
      return;
    }
    _clipboardTimer?.cancel();
    _clipboardSecret = text;
    _clipboardTimer = Timer(clipboardClearDelay, () {
      _clipboardTimer = null;
      unawaited(_clearClipboardIfOurs());
    });
    if (mounted) {
      _showFeedback(
        '$what copied. The clipboard is cleared in '
        '${clipboardClearDelay.inSeconds} seconds.',
      );
    }
  }

  Future<void> _clearClipboardIfOurs() async {
    final secret = _clipboardSecret;
    _clipboardSecret = null;
    if (secret == null) return;
    try {
      final current = await Clipboard.getData(Clipboard.kTextPlain);
      if (current?.text == secret) {
        await Clipboard.setData(const ClipboardData(text: ''));
      }
    } on Object {
      // Best effort: the clipboard may be unavailable (no display).
    }
  }

  /// On exit, a still-pending sensitive copy is erased right away.
  void _clearClipboardNow() {
    _clipboardTimer?.cancel();
    _clipboardTimer = null;
    if (_clipboardSecret != null) unawaited(_clearClipboardIfOurs());
  }

  /// Hides expiring messages at their expiry time even before the bridge
  /// reports the deletion, then refreshes. A single timer, rescheduled
  /// whenever the displayed messages change.
  void _scheduleExpiry() {
    _expiryTimer?.cancel();
    _expiryTimer = null;
    int? earliest;
    for (final message in _messages.value) {
      final expiresAt = _readInt(message['expires_at']);
      if (expiresAt != null &&
          expiresAt > 0 &&
          (earliest == null || expiresAt < earliest)) {
        earliest = expiresAt;
      }
    }
    if (earliest == null) return;
    final delay = Duration(
      milliseconds: earliest - DateTime.now().millisecondsSinceEpoch,
    );
    _expiryTimer = Timer(delay.isNegative ? Duration.zero : delay, () {
      _expiryTimer = null;
      if (!mounted) return;
      final now = DateTime.now().millisecondsSinceEpoch;
      final kept = [
        for (final message in _messages.value)
          if ((_readInt(message['expires_at']) ?? 0) <= 0 ||
              _readInt(message['expires_at'])! > now)
            message,
      ];
      if (kept.length != _messages.value.length) _messages.value = kept;
      if (_bridge != null && _profile.value != null) {
        _messagesRefresh.run(onError: _reportRefreshError);
      }
    });
  }

  /// Shows a flat, inline notice for a few seconds (no animated snack bar).
  void _showFeedback(String message) {
    if (!mounted) return;
    _feedbackTimer?.cancel();
    _feedback.value = message;
    _feedbackTimer = Timer(const Duration(seconds: 6), () {
      if (mounted) _feedback.value = null;
    });
  }

  void _dismissFeedback() {
    _feedbackTimer?.cancel();
    _feedback.value = null;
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
      themeAnimationStyle: AnimationStyle.noAnimation,
      theme: _moireTheme,
      // A click anywhere forces a frame, so the result of the click is drawn
      // even if the compositor stopped delivering frame callbacks.
      builder: (context, child) => Listener(
        behavior: HitTestBehavior.translucent,
        onPointerDown: (_) => _forceFrame(),
        onPointerUp: (_) => _forceFrame(),
        child: child,
      ),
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
        // The panel and the notice are drawn as layers above the page (plain
        // widgets, no route or barrier). Pushing the page down instead used
        // to squeeze the contact list to zero height in normal-sized
        // windows, hiding the Burn Identity buttons.
        body: Stack(
          children: [
            Positioned.fill(
              child: ValueListenableBuilder<Map<String, dynamic>?>(
                valueListenable: _profile,
                builder: (context, profile, _) => profile == null
                    ? _buildProfileScreen()
                    : _buildMessagingScreen(context, profile),
              ),
            ),
            Positioned(
              top: 0,
              left: 0,
              right: 0,
              child: ValueListenableBuilder<_Panel?>(
                valueListenable: _panel,
                builder: (context, panel, _) => panel == null
                    ? const SizedBox.shrink()
                    : _buildPanel(context, panel),
              ),
            ),
            Positioned(
              left: 0,
              right: 0,
              bottom: 0,
              child: ValueListenableBuilder<String?>(
                valueListenable: _feedback,
                builder: (context, message, _) => message == null
                    ? const SizedBox.shrink()
                    : _buildFeedback(context, message),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildFeedback(BuildContext context, String message) {
    final colors = Theme.of(context).colorScheme;
    return ColoredBox(
      color: colors.secondaryContainer,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 4, 4, 4),
        child: Row(
          children: [
            Expanded(
              child: Text(
                message,
                style: TextStyle(color: colors.onSecondaryContainer),
              ),
            ),
            IconButton(
              tooltip: 'Dismiss',
              onPressed: _dismissFeedback,
              icon: const Icon(Icons.close, size: 18),
            ),
          ],
        ),
      ),
    );
  }

  /// A flat panel in the page itself: no route, barrier, elevation, blur or
  /// animation.
  Widget _buildPanel(BuildContext context, _Panel panel) {
    final theme = Theme.of(context);
    final (title, content, actions) = switch (panel) {
      _SettingsPanel() => (
        'Tor and privacy settings',
        _buildSettingsContent(context),
        [
          TextButton(onPressed: _dismissPanel, child: const Text('Cancel')),
          FilledButton(
            onPressed: () => unawaited(_saveTorSettings()),
            child: const Text('Save'),
          ),
        ],
      ),
      _ConfirmPanel() => (
        panel.title,
        Text(panel.message),
        [
          TextButton(
            onPressed: () => _answerConfirm(panel, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => _answerConfirm(panel, true),
            child: Text(panel.action),
          ),
        ],
      ),
      _LabelPanel() => (
        panel.title,
        TextField(
          controller: _labelController,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'Name for this contact (optional)',
            helperText: 'Stored only on this device, never sent.',
          ),
          onSubmitted: (_) => _answerLabel(panel, _labelController.text.trim()),
        ),
        [
          TextButton(
            onPressed: () => _answerLabel(panel, null),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => _answerLabel(panel, _labelController.text.trim()),
            child: Text(panel.action),
          ),
        ],
      ),
      _PathPanel() => (
        panel.title,
        TextField(
          key: const ValueKey('path-field'),
          controller: _pathController,
          autofocus: true,
          decoration: InputDecoration(
            labelText: panel.label,
            helperText: panel.helper,
            helperMaxLines: 3,
          ),
          onSubmitted: (_) => _answerPath(panel, _pathController.text.trim()),
        ),
        [
          TextButton(
            onPressed: () => _answerPath(panel, null),
            child: const Text('Cancel'),
          ),
          FilledButton(
            key: const ValueKey('path-confirm'),
            onPressed: () => _answerPath(panel, _pathController.text.trim()),
            child: Text(panel.action),
          ),
        ],
      ),
      _InvitationPanel() => (
        'One-time invitation',
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Send this code to one person over a channel you trust. It '
              'works exactly once and points to a .onion address created '
              'only for this contact.',
            ),
            const SizedBox(height: 12),
            // Plain text: copying goes through the Copy button, which clears
            // the clipboard again after 20 seconds.
            Text(
              panel.code,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
            ),
          ],
        ),
        [
          TextButton.icon(
            onPressed: () async {
              _dismissPanel();
              await _copySensitive(panel.code, 'Invitation');
            },
            icon: const Icon(Icons.copy, size: 18),
            label: const Text('Copy'),
          ),
          FilledButton(onPressed: _dismissPanel, child: const Text('Done')),
        ],
      ),
    };
    return DecoratedBox(
      decoration: BoxDecoration(
        color: theme.colorScheme.surfaceContainerHigh,
        border: Border(bottom: BorderSide(color: theme.dividerColor)),
      ),
      child: ConstrainedBox(
        constraints: BoxConstraints(
          maxHeight: MediaQuery.sizeOf(context).height * 0.7,
        ),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 608),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                // Only the content scrolls; the buttons below always stay
                // visible and clickable, whatever the window height.
                Flexible(
                  child: SingleChildScrollView(
                    padding: const EdgeInsets.fromLTRB(24, 16, 24, 8),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Text(title, style: theme.textTheme.titleMedium),
                        const SizedBox(height: 12),
                        content,
                      ],
                    ),
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.fromLTRB(24, 4, 24, 12),
                  child: Wrap(
                    alignment: WrapAlignment.end,
                    spacing: 8,
                    children: actions,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildSettingsContent(BuildContext context) {
    final showPanic = _profile.value != null && _bridge != null;
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          'Optional upstream SOCKS5 proxy (host:port) for the Tor started by '
          'MOIRÉ. On Tails MOIRÉ uses the system Tor directly and ignores '
          'this setting.',
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _torProxyController,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'SOCKS5 proxy',
            hintText: '127.0.0.1:9050',
          ),
        ),
        const SizedBox(height: 12),
        // A plain button instead of an animated Switch.
        ValueListenableBuilder<bool>(
          valueListenable: _settingsCover,
          builder: (context, enabled, _) => TextButton.icon(
            key: const ValueKey('cover-traffic-toggle'),
            onPressed: () => _settingsCover.value = !enabled,
            icon: Icon(
              enabled ? Icons.check_box : Icons.check_box_outline_blank,
            ),
            label: Text(
              'Paranoid cover traffic mode: ${enabled ? 'on' : 'off'}',
            ),
          ),
        ),
        const Padding(
          padding: EdgeInsets.only(left: 12),
          child: Text('Send encrypted chaff packets to online contacts.'),
        ),
        if (showPanic) ...[
          const Divider(height: 24),
          const Text(
            'Panic password — a separate confirmation is required before '
            'MOIRÉ data is deleted.',
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _panicPasswordController,
            obscureText: true,
            decoration: const InputDecoration(
              labelText: 'Panic password (at least 12 characters)',
            ),
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _panicPasswordConfirmController,
            obscureText: true,
            decoration: const InputDecoration(
              labelText: 'Confirm panic password',
            ),
          ),
          const Divider(height: 24),
          const Text(
            'Duress password — entered at unlock, it silently destroys all '
            'real data and opens an ordinary-looking decoy profile instead. '
            'No confirmation is shown.',
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _duressPasswordController,
            obscureText: true,
            decoration: const InputDecoration(
              labelText: 'Duress password (at least 12 characters)',
            ),
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _duressPasswordConfirmController,
            obscureText: true,
            decoration: const InputDecoration(
              labelText: 'Confirm duress password',
            ),
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _decoyNameController,
            decoration: const InputDecoration(
              labelText: 'Decoy profile name (optional)',
              hintText: 'Personal',
            ),
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _decoyContactsController,
            decoration: const InputDecoration(
              labelText: 'Decoy contacts, comma-separated (optional, max 2)',
              hintText: 'Mom, Alex',
            ),
          ),
        ],
      ],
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
                  // Static: an indeterminate progress bar repaints every
                  // frame, which is costly with CPU-only rendering.
                  const SizedBox(height: 20),
                  const Row(
                    children: [
                      Icon(Icons.hourglass_empty, size: 18),
                      SizedBox(width: 8),
                      Text('Working…'),
                    ],
                  ),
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
                      subtitle: const Text('Encrypted MOIRÉ profile'),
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
          // One scroll view for the whole pane: whatever the window height,
          // the contact list (and its Burn Identity buttons) stays reachable.
          child: CustomScrollView(
            slivers: [
              SliverToBoxAdapter(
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
                                builder: (context, busy, _) =>
                                    FilledButton.icon(
                                      onPressed: busy
                                          ? null
                                          : _createInvitation,
                                      icon: const Icon(
                                        Icons.add_link,
                                        size: 18,
                                      ),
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
                    ValueListenableBuilder<bool?>(
                      valueListenable: _torOnline,
                      builder: (context, online, _) => Padding(
                        padding: const EdgeInsets.fromLTRB(16, 0, 16, 4),
                        child: Align(
                          alignment: Alignment.centerLeft,
                          child: Text(
                            switch (online) {
                              true => 'Tor connected',
                              false => 'Tor reconnecting · messages are queued',
                              null => 'Tor status unknown',
                            },
                            key: const ValueKey('tor-status'),
                            style: Theme.of(context).textTheme.labelSmall,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              _buildContactList(),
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
        return SliverList.list(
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
                          _showInvitation(invitation);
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
    return LayoutBuilder(
      builder: (context, constraints) => _buildChatColumn(
        active,
        // The header scrolls internally instead of overflowing small windows.
        headerMaxHeight: constraints.maxHeight * 0.4,
      ),
    );
  }

  Widget _buildChatColumn(
    _ActiveConversation active, {
    required double headerMaxHeight,
  }) {
    return Column(
      children: [
        ConstrainedBox(
          constraints: BoxConstraints(maxHeight: headerMaxHeight),
          child: SingleChildScrollView(
            child: ListenableBuilder(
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
                final safetyNumber =
                    contact?['safety_number']?.toString() ?? '';
                final ownAddress = contact?['own_address']?.toString() ?? '';
                final theme = Theme.of(context);
                // A plain column, not a ListTile: buttons inside a ListTile
                // subtitle are not hit-testable once the tile grows taller
                // than its slot in narrow windows.
                return Padding(
                  padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Icon(
                            Icons.circle,
                            size: 12,
                            color: online ? Colors.greenAccent : Colors.grey,
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Text(
                              contact == null
                                  ? active.address
                                  : _contactName(contact),
                              style: theme.textTheme.titleMedium,
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                        ],
                      ),
                      Padding(
                        padding: const EdgeInsets.only(left: 24),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              contact == null ? '' : _contactStatus(contact),
                              style: theme.textTheme.bodySmall,
                            ),
                            if (ownAddress.isNotEmpty)
                              Row(
                                children: [
                                  Flexible(
                                    child: Text(
                                      'Your address for this contact only: '
                                      '${_shortAddress(ownAddress)}',
                                      overflow: TextOverflow.ellipsis,
                                      style: theme.textTheme.bodySmall,
                                    ),
                                  ),
                                  IconButton(
                                    key: const ValueKey('copy-own-address'),
                                    tooltip: 'Copy .onion address',
                                    visualDensity: VisualDensity.compact,
                                    iconSize: 16,
                                    onPressed: () => unawaited(
                                      _copySensitive(
                                        ownAddress,
                                        '.onion address',
                                      ),
                                    ),
                                    icon: const Icon(Icons.copy),
                                  ),
                                ],
                              ),
                            if (safetyNumber.isNotEmpty) ...[
                              Text(
                                'Safety number — compare out of band:',
                                style: theme.textTheme.bodySmall,
                              ),
                              Row(
                                children: [
                                  Flexible(child: Text(safetyNumber)),
                                  IconButton(
                                    key: const ValueKey('copy-safety-number'),
                                    tooltip: 'Copy safety number',
                                    visualDensity: VisualDensity.compact,
                                    iconSize: 16,
                                    onPressed: () => unawaited(
                                      _copySensitive(
                                        safetyNumber,
                                        'Safety number',
                                      ),
                                    ),
                                    icon: const Icon(Icons.copy),
                                  ),
                                ],
                              ),
                            ] else
                              Text(
                                'Safety number unavailable until key exchange.',
                                style: theme.textTheme.bodySmall,
                              ),
                            // Flat choices instead of a dropdown, whose menu
                            // is a route.
                            Wrap(
                              spacing: 2,
                              children: [
                                for (final (seconds, label) in const [
                                  (0, 'No expiry'),
                                  (30, '30 sec'),
                                  (300, '5 min'),
                                ])
                                  TextButton(
                                    key: ValueKey('expiry-$seconds'),
                                    style: TextButton.styleFrom(
                                      backgroundColor:
                                          _messageExpirySeconds.value == seconds
                                          ? theme.colorScheme.primaryContainer
                                          : null,
                                    ),
                                    onPressed: () =>
                                        _messageExpirySeconds.value = seconds,
                                    child: Text(label),
                                  ),
                              ],
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                );
              },
            ),
          ),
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
                    final pending = message['pending'] == true;
                    final time = pending
                        ? 'queued · sent when the contact is reachable'
                        : _messageTime(message['timestamp']);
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
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    if (pending) ...[
                                      Icon(
                                        Icons.schedule,
                                        size: 12,
                                        color: timeStyle?.color,
                                      ),
                                      const SizedBox(width: 4),
                                    ],
                                    Flexible(
                                      child: Text(time, style: timeStyle),
                                    ),
                                  ],
                                ),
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
        ValueListenableBuilder<List<Map<String, dynamic>>>(
          valueListenable: _files,
          builder: (context, files, _) => files.isEmpty
              ? const SizedBox.shrink()
              : _buildFiles(context, files),
        ),
        Row(
          children: [
            Padding(
              padding: const EdgeInsets.only(left: 8),
              child: IconButton(
                key: const ValueKey('attach-file'),
                tooltip: 'Send an encrypted file',
                onPressed: () => unawaited(_attachFile()),
                icon: const Icon(Icons.attach_file),
              ),
            ),
            Expanded(
              child: MessageComposer(
                key: ValueKey(active.id),
                onSend: _sendMessage,
              ),
            ),
          ],
        ),
      ],
    );
  }

  /// The file transfers of the active conversation: progress, Save for a
  /// verified incoming file, and Discard (wipes it from RAM).
  Widget _buildFiles(BuildContext context, List<Map<String, dynamic>> files) {
    final theme = Theme.of(context);
    return ConstrainedBox(
      constraints: const BoxConstraints(maxHeight: 160),
      child: ListView(
        shrinkWrap: true,
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
        children: [
          for (final file in files)
            Row(
              key: ValueKey('file-${file['id']}'),
              children: [
                Icon(
                  file['outgoing'] == true ? Icons.upload_file : Icons.download,
                  size: 18,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    '${file['name'] ?? 'file'} · '
                    '${_formatSize(_readInt(file['size']) ?? 0)} · '
                    '${_fileStatus(file)}',
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.bodySmall,
                  ),
                ),
                if (file['outgoing'] != true && file['status'] == 'ready')
                  TextButton(
                    key: ValueKey('save-file-${file['id']}'),
                    onPressed: () => unawaited(_saveFile(file)),
                    child: const Text('Save'),
                  ),
                IconButton(
                  key: ValueKey('discard-file-${file['id']}'),
                  tooltip: 'Discard (wipes it from memory)',
                  visualDensity: VisualDensity.compact,
                  iconSize: 16,
                  onPressed: () => unawaited(_discardFile(file)),
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
        ],
      ),
    );
  }

  static String _fileStatus(Map<String, dynamic> file) {
    final done = _readInt(file['done']) ?? 0;
    final chunks = _readInt(file['chunks']) ?? 0;
    final progress = chunks > 0 ? ' ${(done * 100 ~/ chunks)}%' : '';
    return switch (file['status']) {
      'queued' => 'queued',
      'sending' => 'sending$progress',
      'sent' => 'sent',
      'receiving' => 'receiving$progress',
      'ready' => 'received · SHA-256 verified',
      'saved' => 'saved',
      'failed' => 'failed: ${file['error'] ?? 'unknown error'}',
      _ => file['status']?.toString() ?? '',
    };
  }

  static String _formatSize(int bytes) {
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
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
