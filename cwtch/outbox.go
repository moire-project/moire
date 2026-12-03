package cwtch

// Outbox and cover rounds.
//
// Cwtch drops a message handed to it while the contact is unreachable (it is
// only marked as failed in the local history). MOIRÉ therefore keeps real
// messages in a RAM-only outbox while Tor or the contact is down, and sends
// them, in order, as soon as the connection is authenticated again.
//
// With paranoid cover traffic enabled the outbox is also the round queue: in
// every round each reachable contact receives exactly one 6144-byte Key Mesh
// envelope, the oldest queued real message or, if none is queued, a chaff
// packet. Both are produced by the same code path, and the moment an envelope
// leaves is drawn with crypto/rand independently of what it carries, so
// neither the round rhythm nor the processing time reveals real traffic.

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"sync/atomic"
	"time"

	"cwtch.im/cwtch/protocol/connections"
	"moire/internal/moireproto"
)

// maxQueuedPerContact bounds the RAM outbox of one contact.
const maxQueuedPerContact = 100

type queuedMessage struct {
	seq       int
	body      []byte
	expiresIn int64
	queuedAt  time.Time
}

func (message *queuedMessage) wipe() {
	clear(message.body)
	message.body = nil
}

// Cover rounds: one envelope per reachable contact every roundBase +
// U[0, roundJitter), dispatched at a random offset inside the round.
const (
	roundBase           = 5 * time.Second
	roundJitter         = 5 * time.Second
	roundPrepareBudget  = 250 * time.Millisecond
	defaultRoundsWindow = 2 * time.Second
)

// randomDuration returns a uniformly random duration in [0, limit).
func randomDuration(limit time.Duration) (time.Duration, error) {
	if limit <= 0 {
		return 0, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)))
	if err != nil {
		return 0, err
	}
	return time.Duration(n.Int64()), nil
}

// connected reports whether Cwtch has an authenticated connection to the
// contact, settled or not.
func (core *officialCore) connected(sp *subProfile, contact *vaultContact) bool {
	if core.peerReachable != nil {
		return core.peerReachable(sp, contact)
	}
	if contact.Peer == "" {
		return false
	}
	state := sp.peer.GetPeerState(contact.Peer)
	return state == connections.AUTHENTICATED || state == connections.SYNCED
}

// reachable reports whether envelopes may be sent to contact now: its Cwtch
// connection is authenticated and has settled (cwtchVersionSettle).
// Caller holds meshMu.
func (core *officialCore) reachable(sp *subProfile, contact *vaultContact) bool {
	if !core.connected(sp, contact) {
		return false
	}
	if m := core.mesh; m != nil {
		since, ok := m.authedAt[contact.ID]
		if !m.outageAt.IsZero() && (!ok || since.Before(m.outageAt)) {
			return false // stale state of a connection lost with Tor
		}
		if ok && time.Since(since) < versionSettle() {
			return false
		}
	}
	return true
}

// cwtchVersionSettle is how long a freshly authenticated Cwtch connection is
// left alone before envelopes are sent on it. Right after authentication
// each side sends its protocol version; until the peer's has arrived, Cwtch
// encodes messages in its old JSON format, which base64-encodes the payload:
// a 6144-byte envelope then exceeds tapir's 8192-byte frame, Cwtch drops it
// ("attempting to send a message that is too big") and closes the
// connection, while its SendMessage already returned success. The version
// message is the first thing the peer sends, one Tor round trip away.
const cwtchVersionSettle = 8 * time.Second

// settleOverride replaces cwtchVersionSettle in tests (nanoseconds; 0: none).
var settleOverride atomic.Int64

func versionSettle() time.Duration {
	if override := settleOverride.Load(); override > 0 {
		return time.Duration(override)
	}
	return cwtchVersionSettle
}

func (core *officialCore) roundsEnabled() bool {
	core.coverMu.RLock()
	defer core.coverMu.RUnlock()
	return core.coverEnabled
}

// enqueueLocked queues a real message. Caller holds meshMu.
func (core *officialCore) enqueueLocked(m *meshState, contactID int, body string, expiresIn int64) error {
	if len(m.outbox[contactID]) >= maxQueuedPerContact {
		return fmt.Errorf("too many messages are waiting for this contact; try again once it is online")
	}
	m.outboxSeq++
	m.outbox[contactID] = append(m.outbox[contactID], &queuedMessage{
		seq:       m.outboxSeq,
		body:      []byte(body),
		expiresIn: expiresIn,
		queuedAt:  time.Now(),
	})
	core.notify(Event{Type: "message", ConversationID: contactID})
	return nil
}

func (m *meshState) dropOutbox(contactID int) {
	for _, message := range m.outbox[contactID] {
		message.wipe()
	}
	delete(m.outbox, contactID)
}

func (m *meshState) wipeOutbox() {
	for contactID := range m.outbox {
		m.dropOutbox(contactID)
	}
}

// sealMessageLocked encrypts one real message and persists the advanced
// ratchet before anything leaves. Caller holds meshMu.
func (core *officialCore) sealMessageLocked(sp *subProfile, session *moireproto.Session, body string, expiresInSeconds int64) ([]byte, int64, error) {
	plaintext, expiresAt, err := moireproto.EncodeMessagePayload(body, expiresInSeconds, time.Now())
	if err != nil {
		return nil, 0, err
	}
	defer clear(plaintext)
	if len(plaintext) > moireproto.MaxMeshPayloadSize {
		return nil, 0, fmt.Errorf("message is too long (maximum %d bytes)", moireproto.MaxMeshPayloadSize)
	}
	envelope, err := session.Seal(moireproto.MessagePacket, plaintext)
	if err != nil {
		return nil, 0, fmt.Errorf("encrypt MOIRÉ message: %w", err)
	}
	// Persist the advanced ratchet before the envelope leaves, so a crash can
	// never make us reuse a message key.
	if err := sp.store.save(session); err != nil {
		return nil, 0, err
	}
	return envelope, expiresAt, nil
}

// recordSentLocked stores the expiry and the plaintext of a sent message in
// the sub-profile's encrypted history. Caller holds meshMu.
func (core *officialCore) recordSentLocked(sp *subProfile, conversationID, messageID int, body string, expiresAt int64) error {
	if messageID < 0 {
		return fmt.Errorf("Cwtch did not persist the sent MOIRÉ message")
	}
	if expiresAt > 0 {
		if err := sp.peer.UpdateMessageAttribute(conversationID, 0, messageID,
			moireproto.ExpirationAttribute, strconv.FormatInt(expiresAt, 10)); err != nil {
			return fmt.Errorf("message was sent but its expiry could not be stored: %w", err)
		}
		core.registerExpiringMessage(sp.onion, conversationID, messageID, expiresAt)
	}
	if err := sp.peer.UpdateMessageAttribute(conversationID, 0, messageID,
		moireproto.PlaintextAttribute, body); err != nil {
		return fmt.Errorf("message was sent but its encrypted local history could not be updated: %w", err)
	}
	return nil
}

// sendNowLocked seals and sends one real message immediately. Caller holds
// meshMu.
func (core *officialCore) sendNowLocked(m *meshState, sp *subProfile, contact *vaultContact, body string, expiresIn int64) error {
	session, err := core.sessionLocked(m, sp, contact.ID)
	if err != nil || !session.CanSend() {
		return fmt.Errorf("the secure session with this contact is still being established; try again once the contact is online")
	}
	envelope, expiresAt, err := core.sealMessageLocked(sp, session, body, expiresIn)
	if err != nil {
		return err
	}
	defer clear(envelope)
	messageID, err := core.send(sp.peer, contact.ConversationID, string(envelope))
	if err != nil {
		return err
	}
	return core.recordSentLocked(sp, contact.ConversationID, messageID, body, expiresAt)
}

// flushOutboxes sends every queued real message whose contact is reachable
// again (outside cover rounds, which drain the outbox themselves).
func (core *officialCore) flushOutboxes() {
	if core.torOffline.Load() || core.roundsEnabled() {
		return
	}
	core.meshMu.Lock()
	m := core.mesh
	var events []Event
	if m != nil {
		for contactID := range m.outbox {
			events = append(events, core.flushContactLocked(m, contactID)...)
		}
	}
	core.meshMu.Unlock()
	for _, notification := range events {
		core.notify(notification)
	}
}

// flushContactLocked sends one contact's queued messages in order and stops
// at the first one that cannot be sent. Caller holds meshMu.
func (core *officialCore) flushContactLocked(m *meshState, contactID int) []Event {
	queue := m.outbox[contactID]
	if len(queue) == 0 || core.torOffline.Load() || core.roundsEnabled() {
		return nil
	}
	contact := m.vault.byID(contactID)
	if contact == nil {
		m.dropOutbox(contactID)
		return nil
	}
	sp := m.subs[contact.SubProfile]
	if sp == nil || contact.State != stateActive || !core.reachable(sp, contact) {
		return nil
	}
	var events []Event
	sent := 0
	for _, message := range queue {
		if err := core.sendNowLocked(m, sp, contact, string(message.body), message.expiresIn); err != nil {
			events = append(events, protocolError(contact.Peer, fmt.Errorf("queued message not sent yet: %w", err)))
			break
		}
		message.wipe()
		sent++
	}
	if sent == len(queue) {
		delete(m.outbox, contactID)
	} else {
		m.outbox[contactID] = append([]*queuedMessage(nil), queue[sent:]...)
	}
	if sent > 0 {
		events = append(events, Event{Type: "message", ConversationID: contactID})
	}
	return events
}

// roundPacket is one envelope prepared for a cover round.
type roundPacket struct {
	sp             *subProfile
	contactID      int
	conversationID int
	envelope       []byte
	message        *queuedMessage // nil for chaff
	expiresAt      int64
	offset         time.Duration
	// file / fileStep: the file packet this envelope carries (files.go).
	file     *fileTransfer
	fileStep int
}

func (packet *roundPacket) wipe() {
	clear(packet.envelope)
	if packet.message != nil {
		packet.message.wipe()
	}
}

// prepareRound seals one envelope for every reachable, established contact:
// its oldest queued message, or chaff. Every envelope goes through the same
// Seal + save path and is exactly MeshEnvelopeSize bytes.
func (core *officialCore) prepareRound(ctx context.Context) ([]*roundPacket, []Event) {
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	m := core.mesh
	if m == nil || core.torOffline.Load() {
		return nil, nil
	}
	window := core.roundDispatchWindow
	if window <= 0 {
		window = defaultRoundsWindow
	}
	var packets []*roundPacket
	var events []Event
	for _, entry := range m.vault.list() {
		if ctx.Err() != nil {
			break
		}
		contact := m.vault.byID(entry.ID)
		if contact == nil || contact.State != stateActive || contact.ConversationID <= 0 {
			continue
		}
		sp := m.subs[contact.SubProfile]
		if sp == nil || !core.reachable(sp, contact) {
			continue
		}
		session, err := core.sessionLocked(m, sp, contact.ID)
		if err != nil || !session.CanSend() {
			continue
		}
		offset, err := randomDuration(window)
		if err != nil {
			events = append(events, protocolError("", fmt.Errorf("generate cover round jitter: %w", err)))
			continue
		}
		packet := &roundPacket{sp: sp, contactID: contact.ID, conversationID: contact.ConversationID, offset: offset}
		if queue := m.outbox[contact.ID]; len(queue) > 0 {
			packet.message = queue[0]
			packet.envelope, packet.expiresAt, err = core.sealMessageLocked(sp, session, string(queue[0].body), queue[0].expiresIn)
			if err != nil {
				packet.message = nil
				events = append(events, protocolError(contact.Peer, fmt.Errorf("queued message not sent yet: %w", err)))
				continue
			}
			m.outbox[contact.ID] = queue[1:]
			if len(m.outbox[contact.ID]) == 0 {
				delete(m.outbox, contact.ID)
			}
		} else {
			pending, err := hasUnacknowledgedMessage(sp.peer, contact.ConversationID, sp.onion)
			if err != nil || pending {
				continue
			}
			// A queued file packet takes the place of chaff: same size, same
			// Seal + save path, same dispatch timing.
			if transfer, step, packetType, payload, fileErr := nextFilePacketLocked(m, contact.ID); transfer != nil {
				if fileErr == nil {
					packet.envelope, fileErr = core.sealFilePacketLocked(sp, session, packetType, payload)
				}
				clear(payload)
				if fileErr == nil {
					packet.file, packet.fileStep = transfer, step
					packets = append(packets, packet)
					continue
				}
				events = append(events, protocolError(contact.Peer, fmt.Errorf("file slice not sent yet: %w", fileErr)))
			}
			packet.envelope, err = core.sealChaffLocked(sp, session)
			if err != nil {
				events = append(events, protocolError("", err))
				continue
			}
		}
		packets = append(packets, packet)
	}
	sort.Slice(packets, func(i, j int) bool { return packets[i].offset < packets[j].offset })
	return packets, events
}

// sealChaffLocked seals one chaff packet and persists the ratchet. The chaff
// payload has the same length as an empty text message would, and is random.
func (core *officialCore) sealChaffLocked(sp *subProfile, session *moireproto.Session) ([]byte, error) {
	noise := make([]byte, 32)
	defer clear(noise)
	if _, err := rand.Read(noise); err != nil {
		return nil, fmt.Errorf("generate chaff payload: %w", err)
	}
	envelope, err := session.Seal(moireproto.ChaffPacket, noise)
	if err != nil {
		return nil, fmt.Errorf("encrypt cover packet: %w", err)
	}
	if err := sp.store.save(session); err != nil {
		return nil, err
	}
	return envelope, nil
}

// dispatchRound sends the prepared envelopes at their random offsets from
// roundStart + roundPrepareBudget, so the dispatch time depends neither on
// the packet type nor on how long sealing took.
func (core *officialCore) dispatchRound(ctx context.Context, roundStart time.Time, packets []*roundPacket) {
	defer func() {
		for _, packet := range packets {
			packet.wipe()
		}
	}()
	for _, packet := range packets {
		wait := time.Until(roundStart.Add(roundPrepareBudget + packet.offset))
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				core.requeue(packets)
				return
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			core.requeue(packets)
			return
		}
		for _, notification := range core.dispatchPacket(packet) {
			core.notify(notification)
		}
		packet.wipe()
		packet.message = nil
		packet.envelope = nil
	}
}

// requeue puts real messages that were sealed but not sent back at the head
// of their outbox (they are sealed again, with fresh keys, next time).
func (core *officialCore) requeue(packets []*roundPacket) {
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	m := core.mesh
	for index := len(packets) - 1; index >= 0; index-- {
		packet := packets[index]
		if packet.message == nil || packet.envelope == nil {
			continue
		}
		clear(packet.envelope)
		packet.envelope = nil
		if m == nil || m.vault.byID(packet.contactID) == nil {
			packet.message.wipe()
			packet.message = nil
			continue
		}
		m.outbox[packet.contactID] = append([]*queuedMessage{packet.message}, m.outbox[packet.contactID]...)
		packet.message = nil
	}
}

func (core *officialCore) dispatchPacket(packet *roundPacket) []Event {
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	m := core.mesh
	if m == nil || m.subs[packet.sp.onion] != packet.sp {
		return nil // burned or closed meanwhile
	}
	if packet.file != nil {
		if err := core.sendTransientLocked(packet.sp, packet.conversationID, string(packet.envelope)); err != nil {
			// Sealed again, with fresh keys, in the next round.
			return []Event{protocolError("", fmt.Errorf("file slice not sent yet: %w", err))}
		}
		return core.advanceFileLocked(m, packet.file, packet.fileStep)
	}
	if packet.message == nil {
		if err := core.sendTransientLocked(packet.sp, packet.conversationID, string(packet.envelope)); err != nil {
			return []Event{protocolError("", fmt.Errorf("send cover packet: %w", err))}
		}
		core.coverMu.Lock()
		core.chaffSent++
		core.coverMu.Unlock()
		return []Event{core.coverStatsEvent()}
	}
	body := string(packet.message.body)
	messageID, err := core.send(packet.sp.peer, packet.conversationID, string(packet.envelope))
	if err != nil {
		// Sealed again, with fresh keys, in the next round.
		m.outbox[packet.contactID] = append([]*queuedMessage{packet.message}, m.outbox[packet.contactID]...)
		packet.message = nil
		return []Event{protocolError("", fmt.Errorf("queued message not sent yet: %w", err))}
	}
	if err := core.recordSentLocked(packet.sp, packet.conversationID, messageID, body, packet.expiresAt); err != nil {
		return []Event{protocolError("", err), {Type: "message", ConversationID: packet.contactID}}
	}
	return []Event{{Type: "message", ConversationID: packet.contactID}}
}

// pendingMessagesLocked lists the queued messages of one contact for the UI.
func pendingMessagesLocked(m *meshState, contactID int, author string) []Message {
	queue := m.outbox[contactID]
	messages := make([]Message, 0, len(queue))
	for _, message := range queue {
		messages = append(messages, Message{
			ID:        -message.seq,
			Body:      string(message.body),
			Author:    author,
			Outgoing:  true,
			Timestamp: message.queuedAt.UTC().Format(time.RFC3339Nano),
			Pending:   true,
		})
	}
	return messages
}
