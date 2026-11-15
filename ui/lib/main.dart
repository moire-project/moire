import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'bridge_client.dart';
import 'message_composer.dart';

void main() {
  runApp(const MoireApp());
}

class MoireApp extends StatefulWidget {
  const MoireApp({super.key});

  @override
  State<MoireApp> createState() => _MoireAppState();
}

class _MoireAppState extends State<MoireApp> {
  final _scaffoldMessengerKey = GlobalKey<ScaffoldMessengerState>();
  final _nameController = TextEditingController();
  final _passwordController = TextEditingController();
  final _contactController = TextEditingController();
  final _torProxyController = TextEditingController();
  final _panicPasswordController = TextEditingController();
  final _panicPasswordConfirmController = TextEditingController();

  final _coverStats = ValueNotifier<({int sent, int filtered})>((
    sent: 0,
    filtered: 0,
  ));
  BridgeClient? _bridge;
  StreamSubscription<Map<String, dynamic>>? _eventSubscription;
  List<String> _profiles = const [];
  final _contacts = ValueNotifier<List<Map<String, dynamic>>>(const []);
  final _messages = ValueNotifier<List<Map<String, dynamic>>>(const []);
  Map<String, dynamic>? _profile;
  int? _activeConversationID;
  int _messageExpirySeconds = 0;
  String? _activeContactAddress;
  String _status = 'Starting Cwtch and Tor...';
  bool _busy = true;
  bool _coverEnabled = false;

  @override
  void initState() {
    super.initState();
    unawaited(_connect());
  }

  @override
  void dispose() {
    _nameController.dispose();
    _passwordController.dispose();
    _contactController.dispose();
    _torProxyController.dispose();
    _panicPasswordController.dispose();
    _panicPasswordConfirmController.dispose();
    _contacts.dispose();
    _messages.dispose();
    _coverStats.dispose();
    unawaited(_closeBridge());
    super.dispose();
  }

  Future<void> _connect() async {
    if (mounted) {
      setState(() {
        _busy = true;
        _status = 'Starting Cwtch and Tor...';
      });
    }

    BridgeClient? bridge;
    StreamSubscription<Map<String, dynamic>>? events;
    try {
      final socks5Proxy = await BridgeClient.readTorSocks5Proxy();
      final coverTraffic = await BridgeClient.readCoverTraffic();
      if (!mounted) return;
      _torProxyController.text = socks5Proxy;
      bridge = await BridgeClient.start(torSocks5Proxy: socks5Proxy);
      if (!mounted) {
        await bridge.close();
        return;
      }
      events = bridge.events.listen((event) {
        unawaited(_handleBridgeEvent(event));
      });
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
      final profiles = response['profiles'];
      if (profiles is! List) {
        throw StateError('The bridge did not return the profile list.');
      }
      final decodedProfiles = _decodeStrings(profiles, 'profile');
      if (!mounted) {
        await events.cancel();
        await bridge.close();
        return;
      }
      setState(() {
        _bridge = bridge;
        _eventSubscription = events;
        _profiles = decodedProfiles;
        _coverEnabled = coverTraffic;
        _busy = false;
        _status = 'Cwtch is running over Tor.';
      });
    } on Object catch (error) {
      await events?.cancel();
      if (bridge != null) {
        await bridge.close();
      }
      if (!mounted) return;
      setState(() {
        _bridge = null;
        _eventSubscription = null;
        _busy = false;
        _status = 'Unable to start the bridge: $error';
      });
    }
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

  Future<void> _restartBridge() async {
    if (!mounted) return;
    final bridge = _bridge;
    final subscription = _eventSubscription;
    setState(() {
      _bridge = null;
      _eventSubscription = null;
      _profile = null;
      _contacts.value = const [];
      _messages.value = const [];
      _activeConversationID = null;
      _activeContactAddress = null;
      _busy = true;
      _status = 'Restarting Cwtch with the updated Tor settings...';
    });
    await subscription?.cancel();
    if (bridge != null) {
      await bridge.close();
    }
    if (mounted) {
      await _connect();
    }
  }

  Future<void> _showTorSettings() async {
    try {
      final currentProxy = await BridgeClient.readTorSocks5Proxy();
      if (!mounted) return;
      _torProxyController.text = currentProxy;
      _panicPasswordController.clear();
      _panicPasswordConfirmController.clear();
      var coverTraffic = _coverEnabled;
      if (!mounted) return;
      final settings =
          await showDialog<
            ({
              String proxy,
              bool coverTraffic,
              String panicPassword,
              String panicPasswordConfirmation,
            })
          >(
            context: context,
            animationStyle: AnimationStyle.noAnimation,
            builder: (context) => StatefulBuilder(
              builder: (context, setDialogState) => AlertDialog(
                title: const Text('Tor and privacy settings'),
                content: SizedBox(
                  width: 420,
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
                        controller: _torProxyController,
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
                        value: coverTraffic,
                        onChanged: (enabled) {
                          setDialogState(() => coverTraffic = enabled);
                        },
                      ),
                      if (_profile != null) ...[
                        const Divider(),
                        const Text(
                          'Panic password — a separate confirmation is required '
                          'before MOIRÉ data is deleted.',
                        ),
                        const SizedBox(height: 8),
                        TextField(
                          controller: _panicPasswordController,
                          obscureText: true,
                          decoration: const InputDecoration(
                            labelText:
                                'Panic password (at least 12 characters)',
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
                      ],
                    ],
                  ),
                ),
                actions: [
                  TextButton(
                    onPressed: () => Navigator.of(context).pop(),
                    child: const Text('Cancel'),
                  ),
                  FilledButton(
                    onPressed: () => Navigator.of(context).pop((
                      proxy: _torProxyController.text.trim(),
                      coverTraffic: coverTraffic,
                      panicPassword: _panicPasswordController.text,
                      panicPasswordConfirmation:
                          _panicPasswordConfirmController.text,
                    )),
                    child: const Text('Save'),
                  ),
                ],
              ),
            ),
          );
      if (!mounted) return;
      final panicPassword = settings?.panicPassword ?? '';
      final panicPasswordConfirmation =
          settings?.panicPasswordConfirmation ?? '';
      _panicPasswordController.clear();
      _panicPasswordConfirmController.clear();
      if (settings == null) return;
      if (panicPassword.isNotEmpty || panicPasswordConfirmation.isNotEmpty) {
        if (panicPassword != panicPasswordConfirmation) {
          throw StateError('The panic passwords do not match.');
        }
        await _request('set_panic_password', password: panicPassword);
      }
      if (_coverEnabled != settings.coverTraffic && _bridge != null) {
        await _request(
          'set_cover_traffic',
          coverTraffic: settings.coverTraffic,
        );
      }
      await BridgeClient.saveTorSocks5Proxy(settings.proxy);
      await BridgeClient.saveCoverTraffic(settings.coverTraffic);
      if (!mounted) return;
      setState(() => _coverEnabled = settings.coverTraffic);
      if (currentProxy != settings.proxy) {
        await _restartBridge();
      }
    } on Object catch (error) {
      if (!mounted) return;
      setState(() => _status = 'Unable to save Tor settings: $error');
      _showFeedback(_status);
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
            setState(() => _status = 'Profile data has been destroyed.');
            _showFeedback(_status);
          }
        } else if (mounted) {
          setState(() => _status = 'Panic mode was cancelled.');
        }
        return;
      }
      final profiles = response['profiles'];
      if (profiles is! List) {
        throw StateError('The bridge did not return the profile list.');
      }
      final decodedProfiles = _decodeStrings(profiles, 'profile');
      if (!mounted) return;
      setState(() {
        _profiles = decodedProfiles;
        _status = _profiles.isEmpty
            ? 'No encrypted profiles were found in this directory.'
            : 'Select an encrypted profile to open.';
      });
    });
  }

  Future<bool> _confirmNuke() async {
    if (!mounted) return false;
    return await showDialog<bool>(
          context: context,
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
        ) ??
        false;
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
    setState(() {
      _profile = Map<String, dynamic>.from(profile);
      _contacts.value = _decodeMaps(contactsResponse['contacts'], 'contacts');
      _messages.value = const [];
      _activeConversationID = null;
      _activeContactAddress = null;
      _status = 'Encrypted profile opened.';
    });
  }

  Future<void> _openLoadedProfile(String profileID) async {
    await _runAction('Opening encrypted profile...', () async {
      await _openProfile(profileID);
    });
  }

  Future<void> _addContact() async {
    final address = _contactController.text.trim();
    await _runAction('Adding contact...', () async {
      final response = await _request('add_contact', address: address);
      final conversationID = response['conversation_id'];
      if (conversationID is! int) {
        throw StateError('The bridge did not return the new conversation.');
      }
      if (!mounted) return;
      _contactController.clear();
      await _refreshContacts();
      await _selectContact(conversationID, address);
    });
  }

  Future<void> _approveContact(Map<String, dynamic> contact) async {
    final conversationID = _readInt(contact['conversation_id']);
    if (conversationID == null) {
      throw StateError('Cererea de contact nu are un ID valid.');
    }
    await _runAction('Approving contact request...', () async {
      await _request('approve_contact', conversationId: conversationID);
      await _refreshContacts();
    });
  }

  Future<void> _selectContact(int conversationID, String address) async {
    if (!mounted) return;
    setState(() {
      _activeConversationID = conversationID;
      _activeContactAddress = address;
    });
    _messages.value = const [];
    await _refreshMessages(conversationID);
  }

  Future<void> _refreshContacts() async {
    final response = await _request('list_contacts');
    if (!mounted) return;
    final contacts = _decodeMaps(response['contacts'], 'contacts');
    if (_sameRecords(_contacts.value, contacts)) return;
    _contacts.value = contacts;
  }

  Future<void> _refreshMessages(int conversationID) async {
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
        expiresInSeconds: _messageExpirySeconds,
      );
      if (mounted && _activeConversationID == conversationID) {
        await _refreshMessages(conversationID);
      }
      return true;
    } on Object catch (error) {
      if (mounted) {
        setState(() => _status = 'Unable to send message: $error');
        _showFeedback(_status);
      }
      return false;
    }
  }

  Future<void> _handleBridgeEvent(Map<String, dynamic> event) async {
    if (!mounted) return;
    if (event['event'] == 'cover_stats') {
      final sent = _readInt(event['chaff_sent']);
      final filtered = _readInt(event['chaff_filtered']);
      if (sent != null && filtered != null) {
        _coverStats.value = (sent: sent, filtered: filtered);
      }
      return;
    }
    if (event['event'] == 'protocol_error') {
      final detail = event['error']?.toString() ?? 'protocol error';
      setState(() => _status = 'MOIRÉ error: $detail');
      _showFeedback(_status);
      return;
    }
    if (_profile == null || _bridge == null) return;
    try {
      switch (event['event']) {
        case 'contacts':
        case 'peer_state':
          await _refreshContacts();
        case 'message':
          await _refreshContacts();
          final conversationID = _readInt(event['conversation_id']);
          if ((conversationID != null &&
                  conversationID == _activeConversationID) ||
              event['peer'] == _activeContactAddress) {
            final activeConversationID = _activeConversationID;
            if (activeConversationID != null) {
              await _refreshMessages(activeConversationID);
            }
          }
      }
    } on Object catch (error) {
      if (mounted) {
        setState(() => _status = 'Unable to update conversation: $error');
        _showFeedback(_status);
      }
    }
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
    if (_busy || _bridge == null) return;
    setState(() {
      _busy = true;
      _status = progress;
    });
    try {
      await action();
    } on Object catch (error) {
      if (mounted) {
        setState(() => _status = 'Error: $error');
        _showFeedback(_status);
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _copyAddress() async {
    final address = _profile?['address'];
    if (address is! String || address.isEmpty) return;
    await Clipboard.setData(ClipboardData(text: address));
    if (mounted) {
      setState(() => _status = 'The .onion address was copied.');
      _showFeedback(_status);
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

  int? _readInt(Object? value) {
    if (value is int) return value;
    if (value is String) return int.tryParse(value);
    return null;
  }

  String _shortAddress(String address) {
    if (address.length <= 24) return address;
    return '${address.substring(0, 12)}…${address.substring(address.length - 8)}';
  }

  String _messageTime(Object? value) {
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
      scaffoldMessengerKey: _scaffoldMessengerKey,
      themeAnimationStyle: AnimationStyle.noAnimation,
      theme: ThemeData(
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
        cardTheme: const CardThemeData(
          elevation: 0,
          shadowColor: Colors.transparent,
        ),
        dialogTheme: const DialogThemeData(
          elevation: 0,
          shadowColor: Colors.transparent,
        ),
        snackBarTheme: const SnackBarThemeData(elevation: 0),
        useMaterial3: true,
      ),
      home: Scaffold(
        appBar: AppBar(
          title: const Text('MOIRÉ'),
          actions: [
            if (_profile != null)
              IconButton(
                tooltip: 'Switch profile',
                onPressed: () {
                  setState(() {
                    _profile = null;
                    _activeConversationID = null;
                    _activeContactAddress = null;
                    _messages.value = const [];
                    _status = 'Select an encrypted profile.';
                  });
                },
                icon: const Icon(Icons.person_outline),
              ),
            IconButton(
              tooltip: 'Tor settings',
              onPressed: _busy ? null : _showTorSettings,
              icon: const Icon(Icons.settings_outlined),
            ),
          ],
        ),
        body: _profile == null
            ? _buildProfileScreen()
            : _buildMessagingScreen(),
      ),
    );
  }

  Widget _buildProfileScreen() {
    final canUseBridge = _bridge != null && !_busy;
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
            Text(_status),
            if (_bridge == null && !_busy) ...[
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
            if (_busy) ...[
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
            for (final profileID in _profiles)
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
  }

  Widget _buildMessagingScreen() {
    final profileAddress = _profile?['address']?.toString() ?? '';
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
                        _profile?['name']?.toString() ?? 'MOIRÉ profile',
                        style: Theme.of(context).textTheme.titleMedium,
                      ),
                      const SizedBox(height: 8),
                      SelectableText(
                        profileAddress,
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                      Align(
                        alignment: Alignment.centerRight,
                        child: TextButton.icon(
                          onPressed: _copyAddress,
                          icon: const Icon(Icons.copy, size: 18),
                          label: const Text('Copy .onion address'),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 12),
                child: Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _contactController,
                        enabled: !_busy,
                        decoration: const InputDecoration(
                          labelText: '.onion address',
                          hintText: 'contact.onion',
                          isDense: true,
                        ),
                        onSubmitted: (_) => _addContact(),
                      ),
                    ),
                    const SizedBox(width: 8),
                    IconButton.filled(
                      tooltip: 'Add contact',
                      onPressed: _busy ? null : _addContact,
                      icon: const Icon(Icons.person_add_alt_1),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 8),
              Expanded(
                child: ValueListenableBuilder<List<Map<String, dynamic>>>(
                  valueListenable: _contacts,
                  builder: (context, contacts, _) {
                    final pending = contacts
                        .where((contact) => contact['accepted'] != true)
                        .toList(growable: false);
                    final accepted = contacts
                        .where((contact) => contact['accepted'] == true)
                        .toList(growable: false);
                    return ListView(
                      children: [
                        if (pending.isNotEmpty) ...[
                          const ListTile(
                            title: Text(
                              'Contact requests',
                              style: TextStyle(fontWeight: FontWeight.w700),
                            ),
                          ),
                          for (final contact in pending)
                            ListTile(
                              title: Text(
                                _shortAddress(contact['address'].toString()),
                              ),
                              subtitle: const Text('Request pending approval'),
                              trailing: TextButton(
                                onPressed: _busy
                                    ? null
                                    : () => _approveContact(contact),
                                child: const Text('Approve'),
                              ),
                            ),
                        ],
                        ValueListenableBuilder<({int sent, int filtered})>(
                          valueListenable: _coverStats,
                          builder: (context, stats, _) => Padding(
                            padding: const EdgeInsets.fromLTRB(12, 4, 12, 12),
                            child: Text(
                              'Cover traffic ${_coverEnabled ? 'on' : 'off'} · '
                              '${stats.sent} chaff sent / ${stats.filtered} filtered',
                              style: Theme.of(context).textTheme.labelSmall,
                            ),
                          ),
                        ),
                        const ListTile(
                          title: Text(
                            'Contacts',
                            style: TextStyle(fontWeight: FontWeight.w700),
                          ),
                        ),
                        if (accepted.isEmpty)
                          const Padding(
                            padding: EdgeInsets.fromLTRB(16, 0, 16, 16),
                            child: Text('No approved contacts yet.'),
                          ),
                        for (final contact in accepted)
                          ListTile(
                            selected:
                                contact['conversation_id'] ==
                                _activeConversationID,
                            leading: Icon(
                              Icons.circle,
                              size: 11,
                              color: contact['online'] == true
                                  ? Colors.greenAccent
                                  : Colors.grey,
                            ),
                            title: Text(
                              _shortAddress(contact['address'].toString()),
                            ),
                            subtitle: Text(
                              contact['online'] == true ? 'Online' : 'Offline',
                            ),
                            onTap: _busy
                                ? null
                                : () {
                                    final id = _readInt(
                                      contact['conversation_id'],
                                    );
                                    final address = contact['address'];
                                    if (id != null && address is String) {
                                      unawaited(_selectContact(id, address));
                                    }
                                  },
                          ),
                      ],
                    );
                  },
                ),
              ),
            ],
          ),
        ),
        const VerticalDivider(width: 1),
        Expanded(child: _buildChat()),
      ],
    );
  }

  Widget _buildChat() {
    final address = _activeContactAddress;
    if (address == null) {
      return Center(
        child: Text(
          'Select a contact to start a conversation.',
          style: Theme.of(context).textTheme.bodyLarge,
        ),
      );
    }
    return Column(
      children: [
        ValueListenableBuilder<List<Map<String, dynamic>>>(
          valueListenable: _contacts,
          builder: (context, contacts, _) {
            final contact = contacts.cast<Map<String, dynamic>?>().firstWhere(
              (item) => item?['conversation_id'] == _activeConversationID,
              orElse: () => null,
            );
            final safetyNumber = contact?['safety_number']?.toString() ?? '';
            return ListTile(
              title: Text(address),
              subtitle: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(contact?['online'] == true ? 'Online' : 'Offline'),
                  if (safetyNumber.isNotEmpty) ...[
                    const Text('Safety number — compare out of band:'),
                    SelectableText(safetyNumber),
                  ] else
                    const Text('Safety number unavailable until key exchange.'),
                ],
              ),
              trailing: DropdownButton<int>(
                value: _messageExpirySeconds,
                items: const [
                  DropdownMenuItem(value: 0, child: Text('No expiry')),
                  DropdownMenuItem(value: 30, child: Text('30 sec')),
                  DropdownMenuItem(value: 300, child: Text('5 min')),
                ],
                onChanged: (value) {
                  if (value != null) {
                    setState(() => _messageExpirySeconds = value);
                  }
                },
              ),
              leading: Icon(
                Icons.circle,
                size: 12,
                color: contact?['online'] == true
                    ? Colors.greenAccent
                    : Colors.grey,
              ),
            );
          },
        ),
        const Divider(height: 1),
        Expanded(
          child: ValueListenableBuilder<List<Map<String, dynamic>>>(
            valueListenable: _messages,
            builder: (context, messages, _) {
              if (messages.isEmpty) {
                return const Center(child: Text('No messages yet. Say hello!'));
              }
              return ListView.builder(
                padding: const EdgeInsets.all(20),
                itemCount: messages.length,
                itemBuilder: (context, index) {
                  final message = messages[index];
                  final isMine = message['author'] == _profile?['address'];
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
                            ? Theme.of(context).colorScheme.primaryContainer
                            : Theme.of(context)
                                  .colorScheme
                                  .surfaceContainerHigh,
                        borderRadius: BorderRadius.circular(16),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.end,
                        children: [
                          SelectableText(message['body']?.toString() ?? ''),
                          if (time.isNotEmpty)
                            Padding(
                              padding: const EdgeInsets.only(top: 4),
                              child: Text(
                                time,
                                style: Theme.of(context).textTheme.labelSmall,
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
        const Divider(height: 1),
        MessageComposer(
          key: ValueKey(_activeConversationID),
          onSend: _sendMessage,
        ),
      ],
    );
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
