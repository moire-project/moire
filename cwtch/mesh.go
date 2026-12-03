package cwtch

// Per-contact sub-profiles ("SimpleX-style" unlinkability over Cwtch):
//
// The root profile the user unlocks never goes online. It only stores an
// encrypted vault that maps each contact to a dedicated Cwtch sub-profile
// with its own v3 onion address. Two contacts therefore never see the same
// address, and burning one contact deletes that sub-profile (keys, onion
// service and history) without touching any other contact.
//
// Contacts are added only through one-time invitations:
//
//  1. Inviter: CreateInvitation creates a sub-profile S_A and returns
//     moire-invite-v1:<S_A onion>.<32-byte token>.
//  2. Invitee: AcceptInvitation creates its own sub-profile S_B, adds S_A as a
//     contact and sends HELLO{token, S_B hybrid key} over Cwtch.
//  3. Inviter: the first HELLO with the right token consumes the invitation
//     (any later HELLO from another onion is rejected and blocked), accepts
//     the conversation, pins the key, bootstraps the Key Mesh as responder
//     and replies HELLO-ACK{S_A hybrid key}.
//  4. Invitee: bootstraps the Key Mesh as initiator and sends an encrypted
//     control packet; the inviter answers with one, and both can now chat.
//
// Every chat message, chaff packet and control packet afterwards is a Key Mesh
// envelope (internal/moireproto/mesh.go).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"cwtch.im/cwtch/event"
	"cwtch.im/cwtch/model"
	"cwtch.im/cwtch/model/attr"
	"cwtch.im/cwtch/model/constants"
	"cwtch.im/cwtch/peer"
	"cwtch.im/cwtch/protocol/connections"
	cwtchtor "git.openprivacy.ca/openprivacy/connectivity/tor"
	"moire/internal/moireproto"
	"moire/privacy"
)

// subProfileName is the public Cwtch profile name of every sub-profile. It is
// deliberately generic so a contact learns nothing from it.
const subProfileName = "MOIRÉ"

const controlReady = "ready"

type meshState struct {
	rootPeer  peer.CwtchPeer
	rootOnion string
	password  string
	vault     *vault
	sessions  map[int]*moireproto.Session
	subs      map[string]*subProfile
	// retries rate-limits invitation handshake resends per contact.
	retries map[int]*handshakeRetry
	// outbox holds real messages waiting for Tor, for the contact, or for
	// the next cover round (outbox.go). RAM only; wiped on close.
	outbox    map[int][]*queuedMessage
	outboxSeq int
	// authedAt is when each contact's Cwtch connection last became
	// authenticated (see cwtchVersionSettle).
	authedAt map[int]time.Time
	// outageAt is when Tor was last seen down. Cwtch keeps reporting the
	// peer state of connections that died with Tor, so after an outage a
	// contact counts as reachable only once a new authentication was seen.
	outageAt time.Time
	// files holds file transfers (files.go). RAM only; wiped on close.
	files fileState
}

// noteTorOutage records that Tor is down now (see meshState.outageAt).
func (core *officialCore) noteTorOutage() {
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	if core.mesh != nil {
		core.mesh.outageAt = time.Now()
	}
}

type handshakeRetry struct {
	attempts int
	next     time.Time
}

const (
	handshakeBackoffBase = 20 * time.Second
	handshakeBackoffMax  = 15 * time.Minute
	// handshakeMaxAttempts bounds how often an invitee re-sends HELLO or the
	// Key Mesh confirmation (about 8 hours with the backoff above). A rejected
	// or vanished inviter then stops receiving traffic; the contact is shown
	// as "stalled" and can be burned.
	handshakeMaxAttempts = 40
)

// allowHandshake reports whether contactID may send another handshake
// message now, and records the attempt (exponential backoff, hard cap).
func (m *meshState) allowHandshake(contactID int, now time.Time) bool {
	retry := m.retries[contactID]
	if retry == nil {
		retry = &handshakeRetry{}
		m.retries[contactID] = retry
	}
	if retry.attempts >= handshakeMaxAttempts || now.Before(retry.next) {
		return false
	}
	retry.attempts++
	delay := handshakeBackoffMax
	if shift := retry.attempts - 1; shift < 16 {
		if d := handshakeBackoffBase << shift; d < handshakeBackoffMax {
			delay = d
		}
	}
	retry.next = now.Add(delay)
	return true
}

func (m *meshState) handshakeStalled(contactID int) bool {
	retry := m.retries[contactID]
	return retry != nil && retry.attempts >= handshakeMaxAttempts
}

// boundToOnePeer reports whether a sub-profile already belongs to exactly
// one contact, so its Cwtch engine must refuse every other peer.
func boundToOnePeer(contact *vaultContact) bool {
	return contact.Role == roleInvitee || contact.State != stateInvited
}

type subProfile struct {
	onion     string
	peer      peer.CwtchPeer
	identity  *moireproto.Identity
	publicKey moireproto.PublicKey
	store     sessionStore
	cancel    context.CancelFunc
	queue     event.Queue
	done      chan struct{}
}

func (sp *subProfile) stop() {
	if sp == nil || sp.cancel == nil {
		return
	}
	sp.cancel()
	sp.queue.Shutdown()
	<-sp.done
	sp.cancel = nil
}

// incomingResult is what processing one stored envelope produced.
type incomingResult struct {
	body      string
	expiresAt int64
	visible   bool
	events    []Event
}

func (core *officialCore) OpenProfile(ctx context.Context, profileID string) (ProfileInfo, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	if core.app == nil {
		return ProfileInfo{}, ErrCoreNotStarted
	}
	if ctx == nil {
		return ProfileInfo{}, fmt.Errorf("open-profile context is required")
	}
	if err := ctx.Err(); err != nil {
		return ProfileInfo{}, err
	}
	root := core.app.GetPeer(profileID)
	if root == nil {
		return ProfileInfo{}, fmt.Errorf("Cwtch profile %q is not loaded", profileID)
	}
	if owner, ok := root.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, subProfileOfAttribute); ok && owner != "" {
		return ProfileInfo{}, fmt.Errorf("profile %q is a per-contact sub-profile", profileID)
	}
	password, ok := core.passwords[profileID]
	if !ok {
		return ProfileInfo{}, fmt.Errorf("unlock the profile with its password before opening it")
	}
	name, _ := root.GetScopedZonedAttribute(attr.PublicScope, attr.ProfileZone, constants.Name)

	core.closeMeshLocked()
	keepRootOffline(root)
	core.app.DeactivatePeerEngine(profileID)
	contactVault, err := loadVault(root)
	if err != nil {
		return ProfileInfo{}, err
	}
	m := &meshState{
		rootPeer:  root,
		rootOnion: profileID,
		password:  password,
		vault:     contactVault,
		sessions:  make(map[int]*moireproto.Session),
		subs:      make(map[string]*subProfile),
		retries:   make(map[int]*handshakeRetry),
		outbox:    make(map[int][]*queuedMessage),
		authedAt:  make(map[int]time.Time),
	}
	core.expiryMu.Lock()
	core.expiring = make(map[expiringMessageKey]int64)
	core.expiryMu.Unlock()
	core.coverMu.Lock()
	core.chaffFiltered = 0
	core.chaffSent = 0
	core.coverMu.Unlock()
	core.removeOrphanSubProfilesLocked(m)

	var attachErrors []string
	core.meshMu.Lock()
	core.mesh = m
	for _, contact := range contactVault.list() {
		sp, err := core.attachSubProfileLocked(m, contact.SubProfile)
		if err != nil {
			attachErrors = append(attachErrors, err.Error())
			continue
		}
		if err := core.loadExpiringMessages(sp, contact); err != nil {
			attachErrors = append(attachErrors, err.Error())
		}
	}
	onions := make([]string, 0, len(m.subs))
	for onion := range m.subs {
		onions = append(onions, onion)
	}
	core.meshMu.Unlock()

	core.activeAddress = profileID
	core.activePeer = root
	if core.acnBootstrapped() {
		for _, onion := range onions {
			core.app.ConfigureConnections(onion, true, true, false)
		}
	}
	core.startExpirySchedulerLocked()
	core.startHandshakeSchedulerLocked()
	core.coverMu.RLock()
	coverEnabled := core.coverEnabled
	core.coverMu.RUnlock()
	if coverEnabled {
		core.startCoverSchedulerLocked()
	}
	for _, message := range attachErrors {
		core.notify(Event{Type: "protocol_error", Error: message})
	}
	if name == "" {
		name = "MOIRÉ profile"
	}
	return ProfileInfo{ID: profileID, Name: name}, nil
}

// CreateInvitation creates a sub-profile dedicated to one future contact and
// returns its one-time invitation code.
func (core *officialCore) CreateInvitation(ctx context.Context, label string) (string, int, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	m, err := core.activeMeshLocked(ctx)
	if err != nil {
		return "", 0, err
	}
	onion, directory, err := core.createSubProfileLocked(m.rootOnion, m.password)
	if err != nil {
		return "", 0, err
	}
	invitation, err := moireproto.NewInvitation(onion)
	if err != nil {
		_ = core.destroySubProfileLocked(onion, directory, m.password)
		return "", 0, err
	}

	core.meshMu.Lock()
	contact := m.vault.add(vaultContact{
		Label:      strings.TrimSpace(label),
		SubProfile: onion,
		Directory:  directory,
		Role:       roleInviter,
		State:      stateInvited,
		Token:      invitation.Token,
	})
	if err := saveVault(m.rootPeer, m.vault); err != nil {
		m.vault.remove(contact.ID)
		core.meshMu.Unlock()
		_ = core.destroySubProfileLocked(onion, directory, m.password)
		return "", 0, err
	}
	_, attachErr := core.attachSubProfileLocked(m, onion)
	core.meshMu.Unlock()
	if attachErr != nil {
		return "", 0, attachErr
	}
	if core.acnBootstrapped() {
		core.app.ConfigureConnections(onion, true, true, false)
	}
	core.notify(Event{Type: "contacts"})
	return invitation.Encode(), contact.ID, nil
}

// AcceptInvitation creates a sub-profile dedicated to the inviting contact,
// connects to the invitation address and presents the one-time token.
func (core *officialCore) AcceptInvitation(ctx context.Context, code, label string) (int, error) {
	invitation, err := moireproto.ParseInvitation(code)
	if err != nil {
		return 0, err
	}
	if !cwtchtor.IsValidHostname(invitation.Address) {
		return 0, fmt.Errorf("%w: invalid onion address", moireproto.ErrInvalidInvitation)
	}
	core.mu.Lock()
	defer core.mu.Unlock()

	m, err := core.activeMeshLocked(ctx)
	if err != nil {
		return 0, err
	}
	core.meshMu.Lock()
	ownInvitation := m.subs[invitation.Address] != nil || m.vault.bySubProfile(invitation.Address) != nil
	existing := m.vault.byPeer(invitation.Address) != nil
	core.meshMu.Unlock()
	if ownInvitation {
		return 0, fmt.Errorf("this invitation was created on this device; send it to your contact instead")
	}
	if existing {
		return 0, fmt.Errorf("this contact has already been added")
	}

	onion, directory, err := core.createSubProfileLocked(m.rootOnion, m.password)
	if err != nil {
		return 0, err
	}
	profile := core.app.GetPeer(onion)
	conversationID, err := profile.NewContactConversation(invitation.Address, model.DefaultP2PAccessControl(), true)
	if err != nil {
		_ = core.destroySubProfileLocked(onion, directory, m.password)
		return 0, fmt.Errorf("add invitation contact: %w", err)
	}

	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	contact := m.vault.add(vaultContact{
		Label:          strings.TrimSpace(label),
		SubProfile:     onion,
		Directory:      directory,
		Role:           roleInvitee,
		State:          stateConnecting,
		Peer:           invitation.Address,
		ConversationID: conversationID,
		Token:          invitation.Token,
	})
	if err := saveVault(m.rootPeer, m.vault); err != nil {
		m.vault.remove(contact.ID)
		_ = core.destroySubProfileLocked(onion, directory, m.password)
		return 0, err
	}
	sp, err := core.attachSubProfileLocked(m, onion)
	if err != nil {
		return 0, err
	}
	if core.acnBootstrapped() {
		core.app.ConfigureConnections(onion, true, true, false)
	}
	// Delivered now if the inviter is reachable; otherwise it is re-sent (with
	// backoff) when the connection is authenticated and by the retry scheduler.
	if m.allowHandshake(contact.ID, time.Now()) {
		if err := core.sendHelloLocked(sp, contact); err != nil {
			core.notify(Event{Type: "protocol_error", Peer: invitation.Address, Error: err.Error()})
		}
	}
	core.notify(Event{Type: "contacts"})
	return contact.ID, nil
}

// BurnIdentity permanently destroys the sub-profile dedicated to one contact:
// its onion service is taken offline, its Cwtch keys, Key Mesh state and
// history are overwritten and deleted, and the contact is removed from the
// vault. No other contact is affected.
func (core *officialCore) BurnIdentity(ctx context.Context, contactID int) error {
	core.mu.Lock()
	defer core.mu.Unlock()

	m, err := core.activeMeshLocked(ctx)
	if err != nil {
		return err
	}
	core.meshMu.Lock()
	contact := m.vault.remove(contactID)
	if contact == nil {
		core.meshMu.Unlock()
		return errUnknownContact
	}
	if err := saveVault(m.rootPeer, m.vault); err != nil {
		m.vault.mu.Lock()
		m.vault.Contacts = append(m.vault.Contacts, contact)
		m.vault.mu.Unlock()
		core.meshMu.Unlock()
		return err
	}
	sp := m.subs[contact.SubProfile]
	delete(m.subs, contact.SubProfile)
	if session := m.sessions[contactID]; session != nil {
		session.Destroy()
		delete(m.sessions, contactID)
	}
	m.dropOutbox(contactID)
	m.files.dropContact(contactID)
	delete(m.retries, contactID)
	core.meshMu.Unlock()

	sp.stop()
	if sp != nil && sp.identity != nil {
		sp.identity.Destroy()
	}
	core.removeExpiringForProfile(contact.SubProfile)
	err = core.destroySubProfileLocked(contact.SubProfile, contact.Directory, m.password)
	clear(contact.Token)
	core.notify(Event{Type: "contacts"})
	releaseMemory()
	return err
}

func (core *officialCore) ListContacts(ctx context.Context) ([]Contact, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	m, err := core.activeMeshLocked(ctx)
	if err != nil {
		return nil, err
	}
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	entries := m.vault.list()
	contacts := make([]Contact, 0, len(entries))
	for _, entry := range entries {
		contact := Contact{
			ConversationID: entry.ID,
			Label:          entry.Label,
			Address:        entry.Peer,
			Role:           entry.Role,
			Status:         entry.State,
			Accepted:       entry.State == stateActive,
			State:          "Disconnected",
		}
		sp := m.subs[entry.SubProfile]
		if sp == nil {
			contact.Status = "unavailable"
			contacts = append(contacts, contact)
			continue
		}
		contact.OwnAddress = sp.onion
		if entry.Role == roleInvitee && (entry.State == stateConnecting || !entry.Confirmed) &&
			m.handshakeStalled(entry.ID) {
			contact.Status = "stalled"
		}
		if entry.State == stateInvited {
			contact.Invitation = moireproto.Invitation{Address: sp.onion, Token: entry.Token}.Encode()
		}
		if entry.Peer != "" {
			state := sp.peer.GetPeerState(entry.Peer)
			if int(state) >= 0 && int(state) < len(connections.ConnectionStateName) {
				contact.State = connections.ConnectionStateName[state]
			}
			contact.Online = state == connections.AUTHENTICATED || state == connections.SYNCED
		}
		if peerKey, ok := pinnedPeerKey(sp.peer); ok {
			if number, err := moireproto.SafetyNumber(sp.publicKey, peerKey); err == nil {
				contact.SafetyNumber = number
			}
		}
		if entry.State == stateActive {
			if session, err := core.sessionLocked(m, sp, entry.ID); err == nil {
				contact.Ready = session.CanSend()
			}
		}
		contacts = append(contacts, contact)
	}
	return contacts, nil
}

func (core *officialCore) ListMessages(ctx context.Context, contactID int) ([]Message, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	m, err := core.activeMeshLocked(ctx)
	if err != nil {
		return nil, err
	}
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	contact := m.vault.byID(contactID)
	if contact == nil {
		return nil, errUnknownContact
	}
	sp := m.subs[contact.SubProfile]
	if sp == nil {
		return nil, fmt.Errorf("the sub-profile for this contact is not available")
	}
	if contact.ConversationID <= 0 {
		return pendingMessagesLocked(m, contactID, sp.onion), nil
	}
	conversationID := contact.ConversationID
	stored, err := sp.peer.GetMostRecentMessages(conversationID, 0, 0, 100)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	messages := make([]Message, 0, len(stored))
	for index := len(stored) - 1; index >= 0; index-- {
		message := stored[index]
		author := message.Attr[constants.AttrAuthor]
		expiresAt, err := readExpiry(message.Attr)
		if err != nil {
			return nil, fmt.Errorf("read expiry for message %d: %w", message.ID, err)
		}
		if expiresAt > 0 && expiresAt <= now {
			if err := sp.peer.DeleteMessage(conversationID, 0, message.ID); err != nil {
				return nil, fmt.Errorf("delete expired message %d: %w", message.ID, err)
			}
			core.removeExpiringMessage(sp.onion, conversationID, message.ID)
			continue
		}
		body, decrypted := message.Attr[moireproto.PlaintextAttribute]
		if !decrypted {
			// An envelope stored while no forwarder was running (for example
			// while another root profile was open) is opened now, once.
			raw := unwrapFromCwtch(message.Body)
			if author != contact.Peer || contact.State != stateActive ||
				!moireproto.LooksLikeMeshEnvelope([]byte(raw)) {
				continue
			}
			result := core.openIncomingLocked(m, sp, contact, conversationID, message.ID, raw)
			if !result.visible {
				continue
			}
			body, expiresAt = result.body, result.expiresAt
		}
		messages = append(messages, Message{
			ID:        message.ID,
			Body:      body,
			Author:    author,
			Outgoing:  author == sp.onion,
			Timestamp: message.Attr[constants.AttrSentTimestamp],
			ExpiresAt: expiresAt,
		})
	}
	return append(messages, pendingMessagesLocked(m, contactID, sp.onion)...), nil
}

func (core *officialCore) SendMessage(ctx context.Context, contactID int, body string) error {
	return core.sendMessage(ctx, contactID, body, 0)
}

func (core *officialCore) SendEphemeralMessage(ctx context.Context, contactID int, body string, expiresInSeconds int64) error {
	if expiresInSeconds != 30 && expiresInSeconds != 300 {
		return fmt.Errorf("message expiry must be 30 or 300 seconds")
	}
	return core.sendMessage(ctx, contactID, body, expiresInSeconds)
}

func (core *officialCore) sendMessage(ctx context.Context, contactID int, body string, expiresInSeconds int64) error {
	core.mu.Lock()
	defer core.mu.Unlock()

	m, err := core.activeMeshLocked(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(body) == "" {
		return fmt.Errorf("message cannot be empty")
	}
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	contact := m.vault.byID(contactID)
	if contact == nil {
		return errUnknownContact
	}
	if contact.State != stateActive {
		return fmt.Errorf("this contact has not completed the invitation handshake yet")
	}
	sp := m.subs[contact.SubProfile]
	if sp == nil {
		return fmt.Errorf("the sub-profile for this contact is not available")
	}
	session, err := core.sessionLocked(m, sp, contact.ID)
	if err != nil || !session.CanSend() {
		return fmt.Errorf("the secure session with this contact is still being established; try again once the contact is online")
	}
	// Reject what can never fit before queueing it.
	probe, _, err := moireproto.EncodeMessagePayload(body, expiresInSeconds, time.Now())
	if err != nil {
		return err
	}
	tooLong := len(probe) > moireproto.MaxMeshPayloadSize
	clear(probe)
	if tooLong {
		return fmt.Errorf("message is too long (maximum %d bytes)", moireproto.MaxMeshPayloadSize)
	}
	// Cover rounds carry real messages in place of chaff; otherwise a message
	// waits in the outbox while Tor or the contact is unreachable (Cwtch
	// would drop it) and earlier queued messages keep their order.
	if core.roundsEnabled() || core.torOffline.Load() || !core.reachable(sp, contact) || len(m.outbox[contact.ID]) > 0 {
		if err := core.enqueueLocked(m, contact.ID, body, expiresInSeconds); err != nil {
			return err
		}
		if !core.torOffline.Load() && !core.reachable(sp, contact) && !core.connected(sp, contact) {
			// Ask Cwtch to (re)connect now; the authenticated event flushes.
			sp.peer.PeerWithOnion(contact.Peer)
		}
		for _, notification := range core.flushContactLocked(m, contact.ID) {
			core.notify(notification)
		}
		return nil
	}
	return core.sendNowLocked(m, sp, contact, body, expiresInSeconds)
}

func (core *officialCore) Events() <-chan Event {
	core.mu.Lock()
	defer core.mu.Unlock()
	return core.events
}

// ---------------------------------------------------------------------------
// Incoming events

func (core *officialCore) forwardSubEvents(ctx context.Context, sp *subProfile) {
	for {
		select {
		case <-ctx.Done():
			return
		case item, ok := <-sp.queue.OutChan():
			if !ok {
				return
			}
			for _, notification := range core.handleSubEvent(sp.onion, item) {
				select {
				case core.events <- notification:
				case <-ctx.Done():
					return
				}
			}
		}
	}
}

func (core *officialCore) handleSubEvent(onion string, item event.Event) []Event {
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	m := core.mesh
	if m == nil {
		return nil
	}
	sp := m.subs[onion]
	contact := m.vault.bySubProfile(onion)
	if sp == nil || contact == nil {
		return nil
	}
	remote := item.Data[event.RemotePeer]
	switch item.EventType {
	case event.NewMessageFromPeer:
		return core.handleIncomingLocked(m, sp, contact, item)
	case event.PeerStateChange:
		if remote == "" || remote != contact.Peer {
			return nil
		}
		state := item.Data[event.ConnectionState]
		var events []Event
		if state == connections.ConnectionStateName[connections.AUTHENTICATED] {
			m.authedAt[contact.ID] = time.Now()
			// Handshake messages are small enough for any packet format;
			// envelopes wait until Cwtch has negotiated its compact one
			// (reachable): the Tor watchdog flushes the outbox every 5 s.
			events = core.resumeHandshakeLocked(m, sp, contact, time.Now())
		} else {
			delete(m.authedAt, contact.ID)
		}
		return append(events, Event{Type: "peer_state", ConversationID: contact.ID, Peer: remote, State: state})
	case event.ContactCreated, event.DeleteContact, event.UpdateConversationAuthorization:
		return []Event{{Type: "contacts"}}
	case event.MessageUpdated:
		return []Event{{Type: "message", ConversationID: contact.ID}}
	case event.ProtocolEngineCreated:
		// Cwtch applies "block unknown peers" only to a running engine, and
		// engines are recreated whenever Tor comes back online.
		if boundToOnePeer(contact) {
			sp.peer.BlockUnknownConnections()
		}
	}
	return nil
}

func (core *officialCore) handleIncomingLocked(m *meshState, sp *subProfile, contact *vaultContact, item event.Event) []Event {
	body := unwrapFromCwtch(item.Data[event.Data])
	remote := item.Data[event.RemotePeer]
	// Cwtch's NewMessageFromPeer event carries the remote onion and the stored
	// message index, but not the conversation ID: resolve it from the onion.
	conversationID, err := strconv.Atoi(item.Data[event.ConversationID])
	if err != nil || conversationID <= 0 {
		info, lookupErr := sp.peer.FetchConversationInfo(remote)
		if lookupErr != nil || info == nil || info.ID <= 0 {
			return []Event{protocolError(remote, fmt.Errorf("incoming message has no known conversation"))}
		}
		conversationID = info.ID
	}
	messageID, err := strconv.Atoi(item.Data[event.Index])
	if err != nil || messageID <= 0 {
		return []Event{protocolError(remote, fmt.Errorf("incoming message has an invalid message ID"))}
	}
	discard := func() { _ = sp.peer.DeleteMessage(conversationID, 0, messageID) }

	if token, key, ok, err := moireproto.ParseHello(body); ok {
		discard()
		clearAfter := token
		defer clear(clearAfter)
		if err != nil {
			return []Event{protocolError(remote, err)}
		}
		return core.acceptHelloLocked(m, sp, contact, remote, conversationID, token, key)
	}
	if key, ok, err := moireproto.ParseHelloAck(body); ok {
		discard()
		if err != nil {
			return []Event{protocolError(remote, err)}
		}
		return core.acceptHelloAckLocked(m, sp, contact, remote, key)
	}
	if remote != contact.Peer || contact.State != stateActive {
		discard()
		if contact.State != stateInvited && remote != contact.Peer {
			// This sub-profile belongs to one contact only.
			_ = sp.peer.BlockConversation(conversationID)
		}
		return nil
	}
	if !moireproto.LooksLikeMeshEnvelope([]byte(body)) {
		discard()
		return []Event{protocolError(remote, fmt.Errorf("discarded a message that was not Key Mesh encrypted"))}
	}
	// Cwtch stores a message before publishing its event, so a concurrent
	// ListMessages may already have opened it. Its key is gone by now; opening
	// it again would fail and must not delete the decrypted message.
	if _, attributes, err := sp.peer.GetChannelMessage(conversationID, 0, messageID); err == nil {
		if _, done := attributes[moireproto.PlaintextAttribute]; done {
			return []Event{{Type: "message", ConversationID: contact.ID, Peer: remote}}
		}
	}
	return core.openIncomingLocked(m, sp, contact, conversationID, messageID, body).events
}

func (core *officialCore) acceptHelloLocked(
	m *meshState, sp *subProfile, contact *vaultContact,
	remote string, conversationID int, token []byte, key moireproto.PublicKey,
) []Event {
	if contact.Role != roleInviter || !cwtchtor.IsValidHostname(remote) {
		return nil
	}
	claimed, isNew, err := m.vault.claim(sp.onion, remote, token)
	if err != nil {
		_ = sp.peer.BlockConversation(conversationID)
		return []Event{protocolError(remote, fmt.Errorf("rejected an invitation attempt: %w", err))}
	}
	if isNew {
		revert := func() {
			m.vault.update(claimed.ID, func(c *vaultContact) { c.State = stateInvited; c.Peer = "" })
		}
		if err := sp.peer.AcceptConversation(conversationID); err != nil {
			revert()
			return []Event{protocolError(remote, fmt.Errorf("accept invited contact: %w", err))}
		}
		if err := pinPeerKey(sp.peer, key); err != nil {
			revert()
			return []Event{protocolError(remote, err)}
		}
		secret, err := moireproto.BootstrapSecret(claimed.Token, remote, sp.onion, key, sp.publicKey)
		if err != nil {
			revert()
			return []Event{protocolError(remote, err)}
		}
		session, err := moireproto.NewResponderSession(secret, sp.identity)
		clear(secret)
		if err == nil {
			err = sp.store.save(session)
		}
		if err != nil {
			revert()
			return []Event{protocolError(remote, err)}
		}
		m.sessions[claimed.ID] = session
		m.vault.update(claimed.ID, func(c *vaultContact) {
			c.ConversationID = conversationID
			clear(c.Token)
			c.Token = nil
		})
		if err := saveVault(m.rootPeer, m.vault); err != nil {
			return []Event{protocolError(remote, err)}
		}
		// This sub-profile now belongs to one contact only.
		sp.peer.BlockUnknownConnections()
	} else if !pinnedKeyEquals(sp.peer, key) {
		return []Event{protocolError(remote, fmt.Errorf("contact %s presented a different MOIRÉ key", remote))}
	} else if session, err := core.sessionLocked(m, sp, claimed.ID); err == nil && session.CanSend() {
		// The invitee has already used the session, so it has our ACK: a
		// repeated HELLO is ignored instead of answered.
		return nil
	}
	ack, err := moireproto.EncodeHelloAck(sp.publicKey)
	if err != nil {
		return []Event{protocolError(remote, err)}
	}
	if err := core.sendTransientLocked(sp, conversationID, ack); err != nil {
		return []Event{protocolError(remote, err), {Type: "contacts"}}
	}
	return []Event{{Type: "contacts"}}
}

func (core *officialCore) acceptHelloAckLocked(
	m *meshState, sp *subProfile, contact *vaultContact,
	remote string, key moireproto.PublicKey,
) []Event {
	if contact.Role != roleInvitee || remote != contact.Peer {
		return nil
	}
	if contact.State == stateConnecting {
		if err := pinPeerKey(sp.peer, key); err != nil {
			return []Event{protocolError(remote, err)}
		}
		secret, err := moireproto.BootstrapSecret(contact.Token, sp.onion, remote, sp.publicKey, key)
		if err != nil {
			return []Event{protocolError(remote, err)}
		}
		session, err := moireproto.NewInitiatorSession(secret, sp.identity, key)
		clear(secret)
		if err == nil {
			err = sp.store.save(session)
		}
		if err != nil {
			return []Event{protocolError(remote, err)}
		}
		m.sessions[contact.ID] = session
		m.vault.update(contact.ID, func(c *vaultContact) {
			c.State = stateActive
			clear(c.Token)
			c.Token = nil
		})
		if err := saveVault(m.rootPeer, m.vault); err != nil {
			return []Event{protocolError(remote, err)}
		}
		delete(m.retries, contact.ID) // new phase: confirmation
	} else if !pinnedKeyEquals(sp.peer, key) {
		return []Event{protocolError(remote, fmt.Errorf("contact %s presented a different MOIRÉ key", remote))}
	}
	events := []Event{{Type: "contacts"}}
	if !contact.Confirmed && m.allowHandshake(contact.ID, time.Now()) {
		if err := core.sendControlLocked(m, sp, contact); err != nil {
			events = append(events, protocolError(remote, err))
		}
	}
	return events
}

// openIncomingLocked opens one stored Key Mesh envelope exactly once. The
// plaintext is stored (SQLCipher) before the advanced ratchet is persisted.
func (core *officialCore) openIncomingLocked(
	m *meshState, sp *subProfile, contact *vaultContact,
	conversationID, messageID int, body string,
) incomingResult {
	remote := contact.Peer
	discard := func() { _ = sp.peer.DeleteMessage(conversationID, 0, messageID) }
	session, err := core.sessionLocked(m, sp, contact.ID)
	if err != nil {
		discard()
		return incomingResult{events: []Event{protocolError(remote, err)}}
	}
	couldSend := session.CanSend()
	packetType, payload, err := session.Open([]byte(body))
	if errors.Is(err, moireproto.ErrMeshReplay) {
		// Cwtch re-sent a message we already received (its ACK was lost).
		discard()
		return incomingResult{}
	}
	if err != nil {
		discard()
		return incomingResult{events: []Event{protocolError(remote, fmt.Errorf("could not decrypt a Key Mesh message: %w", err))}}
	}
	defer clear(payload)

	var result incomingResult
	switch packetType {
	case moireproto.ChaffPacket:
		discard()
		core.coverMu.Lock()
		core.chaffFiltered++
		core.coverMu.Unlock()
		result.events = append(result.events, core.coverStatsEvent())
	case moireproto.ControlPacket:
		discard()
	case moireproto.FileManifestPacket, moireproto.FileChunkPacket:
		// File packets never enter the conversation history: the slices are
		// reassembled in RAM (files.go).
		discard()
		result.events = append(result.events, core.receiveFilePacketLocked(m, contact, packetType, payload)...)
	case moireproto.MessagePacket:
		text, expiresAt, err := moireproto.DecodeMessagePayload(payload, time.Now())
		switch {
		case err != nil:
			discard()
			result.events = append(result.events, protocolError(remote, err))
		case expiresAt > 0 && expiresAt <= time.Now().UnixMilli():
			discard()
		default:
			if expiresAt > 0 {
				if err := sp.peer.UpdateMessageAttribute(conversationID, 0, messageID,
					moireproto.ExpirationAttribute, strconv.FormatInt(expiresAt, 10)); err != nil {
					result.events = append(result.events, protocolError(remote, err))
				}
				core.registerExpiringMessage(sp.onion, conversationID, messageID, expiresAt)
			}
			if err := sp.peer.UpdateMessageAttribute(conversationID, 0, messageID,
				moireproto.PlaintextAttribute, text); err != nil {
				result.events = append(result.events, protocolError(remote, err))
			}
			result.body, result.expiresAt, result.visible = text, expiresAt, true
			result.events = append(result.events, Event{Type: "message", ConversationID: contact.ID, Peer: remote})
		}
	}
	if err := sp.store.save(session); err != nil {
		result.events = append(result.events, protocolError(remote, err))
	}
	if contact.Role == roleInvitee && !contact.Confirmed {
		delete(m.retries, contact.ID)
		m.vault.update(contact.ID, func(c *vaultContact) { c.Confirmed = true })
		if err := saveVault(m.rootPeer, m.vault); err != nil {
			result.events = append(result.events, protocolError(remote, err))
		}
		result.events = append(result.events, Event{Type: "contacts"})
	}
	if contact.Role == roleInviter && !couldSend && session.CanSend() {
		// First envelope from the invitee: confirm, which also rotates our
		// ratchet key for the first time.
		if err := core.sendControlLocked(m, sp, contact); err != nil {
			result.events = append(result.events, protocolError(remote, err))
		}
		result.events = append(result.events, Event{Type: "contacts"})
	}
	return result
}

// resumeHandshakeLocked re-sends whatever the invitee still owes its
// inviter (Cwtch drops messages sent while disconnected and never retries
// them). Every resend, whatever triggered it, goes through the per-contact
// backoff and attempt cap.
func (core *officialCore) resumeHandshakeLocked(m *meshState, sp *subProfile, contact *vaultContact, now time.Time) []Event {
	if contact.Role != roleInvitee || (contact.State == stateActive && contact.Confirmed) {
		return nil
	}
	if !m.allowHandshake(contact.ID, now) {
		return nil
	}
	state := sp.peer.GetPeerState(contact.Peer)
	if state != connections.AUTHENTICATED && state != connections.SYNCED {
		sp.peer.PeerWithOnion(contact.Peer)
	}
	var err error
	switch {
	case contact.State == stateConnecting:
		err = core.sendHelloLocked(sp, contact)
	case contact.State == stateActive && !contact.Confirmed:
		err = core.sendControlLocked(m, sp, contact)
	}
	if err != nil {
		return []Event{protocolError(contact.Peer, err)}
	}
	return nil
}

func (core *officialCore) sendHelloLocked(sp *subProfile, contact *vaultContact) error {
	hello, err := moireproto.EncodeHello(contact.Token, sp.publicKey)
	if err != nil {
		return err
	}
	return core.sendTransientLocked(sp, contact.ConversationID, hello)
}

func (core *officialCore) sendControlLocked(m *meshState, sp *subProfile, contact *vaultContact) error {
	session, err := core.sessionLocked(m, sp, contact.ID)
	if err != nil {
		return err
	}
	envelope, err := session.Seal(moireproto.ControlPacket, []byte(controlReady))
	if err != nil {
		return err
	}
	if err := sp.store.save(session); err != nil {
		return err
	}
	return core.sendTransientLocked(sp, contact.ConversationID, string(envelope))
}

// sendTransientLocked sends a protocol message and removes the local copy so
// it never shows up in the conversation history.
func (core *officialCore) sendTransientLocked(sp *subProfile, conversationID int, body string) error {
	messageID, err := core.send(sp.peer, conversationID, body)
	if err != nil {
		return err
	}
	if messageID >= 0 {
		_ = sp.peer.DeleteMessage(conversationID, 0, messageID)
	}
	return nil
}

func (core *officialCore) send(profile peer.CwtchPeer, conversationID int, body string) (int, error) {
	wire := wrapForCwtch(body)
	if core.sendRaw != nil {
		return core.sendRaw(profile, conversationID, wire)
	}
	return profile.SendMessage(conversationID, wire)
}

// cwtchWire is Cwtch's own message wrapper. Cwtch only stores (and assigns a
// message ID to) outgoing messages in this shape, so every MOIRÉ payload
// travels as a plain text overlay. The overhead is constant, so envelopes
// stay fixed-size on the wire.
type cwtchWire struct {
	Overlay int    `json:"o"`
	Data    string `json:"d"`
}

const cwtchTextOverlay = 1

func wrapForCwtch(body string) string {
	encoded, err := json.Marshal(cwtchWire{Overlay: cwtchTextOverlay, Data: body})
	if err != nil {
		return body
	}
	return string(encoded)
}

func unwrapFromCwtch(raw string) string {
	if !strings.HasPrefix(raw, "{") {
		return raw
	}
	var wire cwtchWire
	if err := json.Unmarshal([]byte(raw), &wire); err != nil || wire.Overlay != cwtchTextOverlay || wire.Data == "" {
		return raw
	}
	return wire.Data
}

// ---------------------------------------------------------------------------
// Sub-profile lifecycle

func (core *officialCore) activeMeshLocked(ctx context.Context) (*meshState, error) {
	if core.app == nil {
		return nil, ErrCoreNotStarted
	}
	if ctx == nil {
		return nil, fmt.Errorf("operation context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	core.meshMu.Lock()
	m := core.mesh
	core.meshMu.Unlock()
	if m == nil || core.activePeer == nil {
		return nil, fmt.Errorf("no Cwtch profile is open")
	}
	return m, nil
}

func (core *officialCore) acnBootstrapped() bool {
	if core.acn == nil {
		return false
	}
	progress, _ := core.acn.GetBootstrapStatus()
	return progress == 100
}

// createSubProfileLocked creates an encrypted Cwtch profile (new ed25519 key,
// new v3 onion address) owned by rootOnion, with the root's password.
func (core *officialCore) createSubProfileLocked(rootOnion, password string) (string, string, error) {
	return core.createSubProfileWithAutostartLocked(rootOnion, password, true)
}

// createSubProfileWithAutostartLocked creates a sub-profile; with autostart
// false Cwtch never starts its engine on its own (attachSubProfileLocked
// enables autostart when the profile is opened).
func (core *officialCore) createSubProfileWithAutostartLocked(rootOnion, password string, autostart bool) (string, string, error) {
	before := profileDirectories(core.root)
	onion := core.app.CreateProfile(subProfileName, password, autostart)
	if onion == "" {
		return "", "", fmt.Errorf("Cwtch could not create a contact sub-profile")
	}
	directory := ""
	for name := range profileDirectories(core.root) {
		if !before[name] {
			if directory != "" {
				directory = ""
				break
			}
			directory = name
		}
	}
	profile := core.app.GetPeer(onion)
	if profile == nil {
		return "", "", fmt.Errorf("Cwtch did not register the contact sub-profile")
	}
	profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, subProfileOfAttribute, rootOnion)
	if stored, ok := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, subProfileOfAttribute); !ok || stored != rootOnion {
		_ = core.destroySubProfileLocked(onion, directory, password)
		return "", "", fmt.Errorf("persist contact sub-profile owner")
	}
	core.rememberPassword(onion, password)
	return onion, directory, nil
}

// destroySubProfileLocked takes a sub-profile offline and erases its storage.
func (core *officialCore) destroySubProfileLocked(onion, directory, password string) error {
	delete(core.passwords, onion)
	if core.app.GetPeer(onion) == nil {
		if directory == "" {
			return nil
		}
		return privacy.EraseProfileDirectory(core.root, directory)
	}
	if directory == "" {
		// Unknown directory (e.g. an orphan): let Cwtch locate and delete it.
		core.app.DeleteProfile(onion, password)
		if core.app.GetPeer(onion) != nil {
			return fmt.Errorf("Cwtch could not delete sub-profile %s", onion)
		}
		return nil
	}
	// Shutting the peer down closes its database and removes its onion
	// service from Tor; then every file is overwritten and deleted.
	core.app.ShutdownPeer(onion)
	return privacy.EraseProfileDirectory(core.root, directory)
}

func (core *officialCore) attachSubProfileLocked(m *meshState, onion string) (*subProfile, error) {
	if existing := m.subs[onion]; existing != nil {
		return existing, nil
	}
	profile := core.app.GetPeer(onion)
	if profile == nil {
		return nil, fmt.Errorf("contact sub-profile %s is not loaded", onion)
	}
	identity, publicKey, err := loadProtocolIdentity(profile)
	if err != nil {
		return nil, err
	}
	profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, constants.PeerAutostart, event.True)
	queue := event.NewQueue()
	bus := core.app.GetEventBus(onion)
	for _, eventType := range []event.Type{
		event.NewMessageFromPeer,
		event.PeerStateChange,
		event.ContactCreated,
		event.DeleteContact,
		event.UpdateConversationAuthorization,
		event.MessageUpdated,
		event.ProtocolEngineCreated,
	} {
		bus.Subscribe(eventType, queue)
	}
	ctx, cancel := context.WithCancel(context.Background())
	store := sessionStore{profile: profile, onion: onion}
	if contact := m.vault.bySubProfile(onion); contact != nil && contact.Directory != "" {
		directory := filepath.Join(core.root, "profiles", contact.Directory)
		if info, err := os.Stat(directory); err == nil && info.IsDir() {
			store.directory = directory
		}
	}
	sp := &subProfile{
		onion: onion, peer: profile, identity: identity, publicKey: publicKey,
		store: store, cancel: cancel, queue: queue, done: make(chan struct{}),
	}
	go func() {
		defer close(sp.done)
		core.forwardSubEvents(ctx, sp)
	}()
	m.subs[onion] = sp
	if contact := m.vault.bySubProfile(onion); contact != nil && boundToOnePeer(contact) {
		profile.BlockUnknownConnections()
	}
	return sp, nil
}

// removeOrphanSubProfilesLocked deletes sub-profiles of this root that the
// vault no longer references (e.g. a burn interrupted after the vault was
// saved).
func (core *officialCore) removeOrphanSubProfilesLocked(m *meshState) {
	for _, onion := range core.app.ListAllProfiles() {
		profile := core.app.GetPeer(onion)
		if profile == nil {
			continue
		}
		owner, ok := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, subProfileOfAttribute)
		if !ok || owner != m.rootOnion || m.vault.bySubProfile(onion) != nil {
			continue
		}
		_ = core.destroySubProfileLocked(onion, "", m.password)
	}
}

// closeMeshLocked stops all per-contact processing and wipes in-memory keys.
func (core *officialCore) closeMeshLocked() {
	core.stopCoverSchedulerLocked()
	core.stopExpirySchedulerLocked()
	core.stopHandshakeSchedulerLocked()
	core.meshMu.Lock()
	m := core.mesh
	core.mesh = nil
	core.meshMu.Unlock()
	core.activeAddress = ""
	core.activePeer = nil
	if m == nil {
		return
	}
	for onion, sp := range m.subs {
		sp.stop()
		if sp.identity != nil {
			sp.identity.Destroy()
		}
		if core.app != nil {
			core.app.DeactivatePeerEngine(onion)
		}
	}
	for _, session := range m.sessions {
		session.Destroy()
	}
	core.meshMu.Lock()
	m.wipeOutbox()
	m.files.wipe()
	core.meshMu.Unlock()
	core.expiryMu.Lock()
	core.expiring = nil
	core.expiryMu.Unlock()
}

func profileDirectories(root string) map[string]bool {
	names := make(map[string]bool)
	entries, err := os.ReadDir(filepath.Join(root, "profiles"))
	if err != nil {
		return names
	}
	for _, entry := range entries {
		if entry.IsDir() {
			names[entry.Name()] = true
		}
	}
	return names
}

// ---------------------------------------------------------------------------
// Keys and sessions

func (core *officialCore) sessionLocked(m *meshState, sp *subProfile, contactID int) (*moireproto.Session, error) {
	if session := m.sessions[contactID]; session != nil {
		return session, nil
	}
	session, err := sp.store.load()
	if err != nil {
		return nil, err
	}
	m.sessions[contactID] = session
	return session, nil
}

func pinPeerKey(profile peer.CwtchPeer, key moireproto.PublicKey) error {
	binaryKey, err := key.Binary()
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(binaryKey)
	if existing, ok := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, peerKeyAttributeV2); ok && existing != "" {
		if existing != encoded {
			return fmt.Errorf("MOIRÉ key changed for this contact; refusing automatic replacement")
		}
		return nil
	}
	profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, peerKeyAttributeV2, encoded)
	if stored, ok := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, peerKeyAttributeV2); !ok || stored != encoded {
		return fmt.Errorf("persist pinned MOIRÉ key")
	}
	return nil
}

func pinnedPeerKey(profile peer.CwtchPeer) (moireproto.PublicKey, bool) {
	encoded, ok := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, peerKeyAttributeV2)
	if !ok || encoded == "" {
		return moireproto.PublicKey{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return moireproto.PublicKey{}, false
	}
	key, err := moireproto.PublicKeyFromBinary(raw)
	return key, err == nil
}

func pinnedKeyEquals(profile peer.CwtchPeer, key moireproto.PublicKey) bool {
	pinned, ok := pinnedPeerKey(profile)
	if !ok {
		return false
	}
	a, errA := pinned.Binary()
	b, errB := key.Binary()
	return errA == nil && errB == nil && string(a) == string(b)
}

// loadProtocolIdentity loads (or creates and stores) the profile's hybrid
// ML-KEM-768 + X25519 identity key.
func loadProtocolIdentity(profile peer.CwtchPeer) (*moireproto.Identity, moireproto.PublicKey, error) {
	encodedPrivate, exists := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, moireproto.PrivateKeyAttribute)
	var identity *moireproto.Identity
	if exists {
		privateBytes, err := base64.StdEncoding.DecodeString(encodedPrivate)
		if err != nil {
			return nil, moireproto.PublicKey{}, fmt.Errorf("decode encrypted MOIRÉ profile key: %w", err)
		}
		identity, err = moireproto.IdentityFromPrivateBytes(privateBytes)
		clear(privateBytes)
		if err != nil {
			return nil, moireproto.PublicKey{}, fmt.Errorf("load encrypted MOIRÉ profile key: %w", err)
		}
	} else {
		var err error
		identity, err = moireproto.GenerateIdentity()
		if err != nil {
			return nil, moireproto.PublicKey{}, err
		}
		privateBytes, err := identity.PrivateBytes()
		if err != nil {
			return nil, moireproto.PublicKey{}, err
		}
		encodedPrivate = base64.StdEncoding.EncodeToString(privateBytes)
		clear(privateBytes)
		profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, moireproto.PrivateKeyAttribute, encodedPrivate)
		stored, ok := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, moireproto.PrivateKeyAttribute)
		if !ok || stored != encodedPrivate {
			return nil, moireproto.PublicKey{}, fmt.Errorf("persist encrypted MOIRÉ profile key")
		}
	}
	publicKey, err := identity.PublicKey()
	if err != nil {
		return nil, moireproto.PublicKey{}, err
	}
	return identity, publicKey, nil
}

// ---------------------------------------------------------------------------
// Notifications

func protocolError(peerAddress string, err error) Event {
	return Event{Type: "protocol_error", Peer: peerAddress, Error: err.Error()}
}

// notify delivers an event without blocking the caller.
func (core *officialCore) notify(notification Event) {
	select {
	case core.events <- notification:
	default:
	}
}

func (core *officialCore) forwardProtocolError(ctx context.Context, peerAddress string, err error) {
	select {
	case core.events <- protocolError(peerAddress, err):
	case <-ctx.Done():
	}
}

func (core *officialCore) coverStatsEvent() Event {
	core.coverMu.RLock()
	defer core.coverMu.RUnlock()
	return Event{
		Type:          "cover_stats",
		CoverEnabled:  core.coverEnabled,
		ChaffSent:     core.chaffSent,
		ChaffFiltered: core.chaffFiltered,
	}
}

func (core *officialCore) emitCoverStats() { core.notify(core.coverStatsEvent()) }

// ---------------------------------------------------------------------------
// Handshake retries

// handshakeRetryInterval is how often the scheduler checks for unfinished
// invitation handshakes; each contact is additionally rate-limited by
// allowHandshake. Cwtch silently drops a message sent while the peer is offline
// or while a connection is being replaced, and its own reconnect backoff can
// take minutes, so relying only on the "Authenticated" event is not enough.
const handshakeRetryInterval = 20 * time.Second

func (core *officialCore) startHandshakeSchedulerLocked() {
	if core.handshakeCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	core.handshakeCancel = cancel
	core.handshakeDone = done
	go func() {
		defer close(done)
		ticker := time.NewTicker(handshakeRetryInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			for _, notification := range core.retryHandshakes(time.Now()) {
				select {
				case core.events <- notification:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
}

func (core *officialCore) stopHandshakeSchedulerLocked() {
	if core.handshakeCancel == nil {
		return
	}
	core.handshakeCancel()
	done := core.handshakeDone
	core.handshakeCancel = nil
	core.handshakeDone = nil
	<-done
}

// retryHandshakes re-sends what every invitee still owes its inviter (HELLO,
// or the Key Mesh confirmation) and asks Cwtch to (re)connect. Both messages
// are idempotent on the inviter's side.
func (core *officialCore) retryHandshakes(now time.Time) []Event {
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	m := core.mesh
	if m == nil {
		return nil
	}
	var events []Event
	for _, entry := range m.vault.list() {
		if entry.Role != roleInvitee || (entry.State == stateActive && entry.Confirmed) {
			continue
		}
		sp := m.subs[entry.SubProfile]
		contact := m.vault.byID(entry.ID)
		if sp == nil || contact == nil {
			continue
		}
		events = append(events, core.resumeHandshakeLocked(m, sp, contact, now)...)
	}
	return events
}

// ---------------------------------------------------------------------------
// Cover traffic

func (core *officialCore) SetCoverTraffic(ctx context.Context, enabled bool) error {
	if ctx == nil {
		return fmt.Errorf("cover traffic context is required")
	}
	core.mu.Lock()
	if core.app == nil {
		core.mu.Unlock()
		return ErrCoreNotStarted
	}
	if err := ctx.Err(); err != nil {
		core.mu.Unlock()
		return err
	}
	core.coverMu.Lock()
	core.coverEnabled = enabled
	core.coverMu.Unlock()
	core.meshMu.Lock()
	open := core.mesh != nil
	core.meshMu.Unlock()
	if enabled && open {
		core.startCoverSchedulerLocked()
	} else if !enabled {
		core.stopCoverSchedulerLocked()
		// Messages waiting for the next round go out on the normal path.
		core.flushOutboxes()
	}
	core.mu.Unlock()
	core.emitCoverStats()
	return nil
}

func (core *officialCore) startCoverSchedulerLocked() {
	if core.coverCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	core.coverCancel = cancel
	core.coverDone = done
	go func() {
		defer close(done)
		core.runCoverScheduler(ctx)
	}()
}

func (core *officialCore) stopCoverSchedulerLocked() {
	if core.coverCancel == nil {
		return
	}
	core.coverCancel()
	done := core.coverDone
	core.coverCancel = nil
	core.coverDone = nil
	<-done
}

// runCoverScheduler runs Vuvuzela-style rounds: every roundBase +
// U[0, roundJitter) (crypto/rand) each reachable contact gets one envelope,
// a queued real message or chaff, dispatched at a random offset (outbox.go).
func (core *officialCore) runCoverScheduler(ctx context.Context) {
	for {
		jitter, err := randomDuration(roundJitter)
		if err != nil {
			core.forwardProtocolError(ctx, "", fmt.Errorf("generate cover traffic jitter: %w", err))
			return
		}
		timer := time.NewTimer(roundBase + jitter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		roundStart := time.Now()
		packets, events := core.prepareRound(ctx)
		for _, notification := range events {
			core.notify(notification)
		}
		core.dispatchRound(ctx, roundStart, packets)
	}
}

// sendChaffLocked seals one chaff packet through the contact's Key Mesh
// session (so it also rotates keys), persists the ratchet and sends it.
// Contacts whose session cannot send yet are skipped. Caller holds meshMu.
func (core *officialCore) sendChaffLocked(m *meshState, sp *subProfile, contactID, conversationID int) error {
	session, err := core.sessionLocked(m, sp, contactID)
	if err != nil || !session.CanSend() {
		return nil
	}
	envelope, err := core.sealChaffLocked(sp, session)
	if err != nil {
		return err
	}
	defer clear(envelope)
	if err := core.sendTransientLocked(sp, conversationID, string(envelope)); err != nil {
		return fmt.Errorf("send cover packet: %w", err)
	}
	core.coverMu.Lock()
	core.chaffSent++
	core.coverMu.Unlock()
	core.emitCoverStats()
	return nil
}

func hasUnacknowledgedMessage(profile peer.CwtchPeer, conversationID int, address string) (bool, error) {
	messages, err := profile.GetMostRecentMessages(conversationID, 0, 0, 100)
	if err != nil {
		return false, err
	}
	for _, message := range messages {
		if message.Attr[constants.AttrAuthor] == address && message.Attr[constants.AttrAck] != event.True {
			return true, nil
		}
	}
	return false, nil
}

// ---------------------------------------------------------------------------
// Expiring messages

type expiringMessageKey struct {
	profile        string
	conversationID int
	messageID      int
}

func (core *officialCore) startExpirySchedulerLocked() {
	if core.expiryCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	core.expiryCancel = cancel
	core.expiryDone = done
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			if err := core.expireDueMessages(); err != nil {
				core.forwardProtocolError(ctx, "", fmt.Errorf("expire messages: %w", err))
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (core *officialCore) stopExpirySchedulerLocked() {
	if core.expiryCancel == nil {
		return
	}
	core.expiryCancel()
	done := core.expiryDone
	core.expiryCancel = nil
	core.expiryDone = nil
	<-done
}

func (core *officialCore) loadExpiringMessages(sp *subProfile, contact vaultContact) error {
	if contact.ConversationID <= 0 {
		return nil
	}
	for offset := 0; ; {
		messages, err := sp.peer.GetMostRecentMessages(contact.ConversationID, 0, offset, 100)
		if err != nil {
			return fmt.Errorf("list messages for expiry: %w", err)
		}
		for _, message := range messages {
			expiresAt, err := readExpiry(message.Attr)
			if err != nil {
				return fmt.Errorf("read message %d expiry: %w", message.ID, err)
			}
			if expiresAt > 0 {
				core.registerExpiringMessage(sp.onion, contact.ConversationID, message.ID, expiresAt)
			}
		}
		if len(messages) < 100 {
			return nil
		}
		offset += len(messages)
	}
}

func (core *officialCore) expireDueMessages() error {
	now := time.Now().UnixMilli()
	core.expiryMu.Lock()
	due := make(map[expiringMessageKey]int64)
	for key, expiresAt := range core.expiring {
		if expiresAt <= now {
			due[key] = expiresAt
		}
	}
	core.expiryMu.Unlock()

	var firstErr error
	for key, expiresAt := range due {
		core.meshMu.Lock()
		var profile peer.CwtchPeer
		contactID := 0
		if m := core.mesh; m != nil {
			if sp := m.subs[key.profile]; sp != nil {
				profile = sp.peer
			}
			if contact := m.vault.bySubProfile(key.profile); contact != nil {
				contactID = contact.ID
			}
		}
		core.meshMu.Unlock()
		if profile != nil {
			if err := profile.DeleteMessage(key.conversationID, 0, key.messageID); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("delete expired message %d: %w", key.messageID, err)
				continue
			}
		}
		core.expiryMu.Lock()
		if core.expiring[key] == expiresAt {
			delete(core.expiring, key)
		}
		core.expiryMu.Unlock()
		if contactID != 0 {
			core.notify(Event{Type: "message", ConversationID: contactID})
		}
	}
	return firstErr
}

func (core *officialCore) registerExpiringMessage(profile string, conversationID, messageID int, expiresAt int64) {
	core.expiryMu.Lock()
	if core.expiring == nil {
		core.expiring = make(map[expiringMessageKey]int64)
	}
	core.expiring[expiringMessageKey{profile: profile, conversationID: conversationID, messageID: messageID}] = expiresAt
	core.expiryMu.Unlock()
}

func (core *officialCore) removeExpiringMessage(profile string, conversationID, messageID int) {
	core.expiryMu.Lock()
	delete(core.expiring, expiringMessageKey{profile: profile, conversationID: conversationID, messageID: messageID})
	core.expiryMu.Unlock()
}

func (core *officialCore) removeExpiringForProfile(profile string) {
	core.expiryMu.Lock()
	for key := range core.expiring {
		if key.profile == profile {
			delete(core.expiring, key)
		}
	}
	core.expiryMu.Unlock()
}

func readExpiry(attributes map[string]string) (int64, error) {
	value := attributes[moireproto.ExpirationAttribute]
	if value == "" {
		return 0, nil
	}
	expiresAt, err := strconv.ParseInt(value, 10, 64)
	if err != nil || expiresAt <= 0 {
		return 0, fmt.Errorf("invalid expiry timestamp %q", value)
	}
	return expiresAt, nil
}
