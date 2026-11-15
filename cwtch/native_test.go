package cwtch

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	cwtchapp "cwtch.im/cwtch/app"
	"cwtch.im/cwtch/event"
	"cwtch.im/cwtch/model"
	"cwtch.im/cwtch/model/attr"
	"cwtch.im/cwtch/model/constants"
	"cwtch.im/cwtch/peer"
	"git.openprivacy.ca/openprivacy/connectivity"
	cwtchtor "git.openprivacy.ca/openprivacy/connectivity/tor"
	"moire/internal/moireproto"
)

type testCwtchApplication struct {
	cwtchapp.Application
	profile          peer.CwtchPeer
	bus              event.Manager
	createdAutostart bool
	configured       int
}

func (app *testCwtchApplication) CreateProfile(_, _ string, autostart bool) string {
	app.createdAutostart = autostart
	return "profile-id"
}

func (app *testCwtchApplication) GetPeer(string) peer.CwtchPeer {
	return app.profile
}

func (app *testCwtchApplication) GetEventBus(string) event.Manager {
	return app.bus
}

func (app *testCwtchApplication) ConfigureConnections(string, bool, bool, bool) {
	app.configured++
}

type testCwtchPeer struct {
	peer.CwtchPeer
	attributes        map[string]string
	conversation      *model.Conversation
	replacedBody      string
	deletedID         int
	sentBody          string
	updatedKey        string
	messages          []model.ConversationMessage
	deletedIDs        []int
	updatedAttributes map[string]string
	onKeyRequest      func()
}

func (profile *testCwtchPeer) GetScopedZonedAttribute(_ attr.Scope, _ attr.Zone, key string) (string, bool) {
	if value, ok := profile.attributes[key]; ok {
		return value, true
	}
	return "", false
}

func (profile *testCwtchPeer) SetScopedZonedAttribute(_ attr.Scope, _ attr.Zone, key, value string) {
	profile.attributes[key] = value
}

func (profile *testCwtchPeer) FetchConversations() ([]*model.Conversation, error) {
	if profile.conversation == nil {
		return nil, nil
	}
	return []*model.Conversation{profile.conversation}, nil
}

func (profile *testCwtchPeer) FetchConversationInfo(handle string) (*model.Conversation, error) {
	if profile.conversation != nil && profile.conversation.Handle == handle {
		return profile.conversation, nil
	}
	return nil, nil
}

func (profile *testCwtchPeer) SendScopedZonedGetValToContact(int, attr.Scope, attr.Zone, string) {
	if profile.onKeyRequest != nil {
		profile.onKeyRequest()
	}
}

func (profile *testCwtchPeer) GetConversationInfo(id int) (*model.Conversation, error) {
	if profile.conversation != nil && profile.conversation.ID == id {
		return profile.conversation, nil
	}
	return nil, nil
}

func (profile *testCwtchPeer) ReplaceMessage(_, _, _ int, body string) error {
	profile.replacedBody = body
	return nil
}

func (profile *testCwtchPeer) UpdateMessageAttribute(_, _, _ int, key, value string) error {
	profile.updatedKey = key
	profile.replacedBody = value
	if profile.updatedAttributes == nil {
		profile.updatedAttributes = make(map[string]string)
	}
	profile.updatedAttributes[key] = value
	return nil
}

func (profile *testCwtchPeer) DeleteMessage(_, _, messageID int) error {
	profile.deletedID = messageID
	profile.deletedIDs = append(profile.deletedIDs, messageID)
	for index, message := range profile.messages {
		if message.ID == messageID {
			profile.messages = append(profile.messages[:index], profile.messages[index+1:]...)
			break
		}
	}
	return nil
}

func (profile *testCwtchPeer) GetMostRecentMessages(_ int, _ int, offset int, limit uint) ([]model.ConversationMessage, error) {
	if offset >= len(profile.messages) {
		return nil, nil
	}
	end := offset + int(limit)
	if end > len(profile.messages) {
		end = len(profile.messages)
	}
	return append([]model.ConversationMessage(nil), profile.messages[offset:end]...), nil
}

func (profile *testCwtchPeer) SendMessage(_ int, body string) (int, error) {
	profile.sentBody = body
	return 21, nil
}

type testACN struct {
	connectivity.ACN
	progress int
}

func (acn *testACN) GetBootstrapStatus() (int, string) {
	return acn.progress, ""
}

func TestCreateProfileEnablesAutostart(t *testing.T) {
	app := &testCwtchApplication{}
	core := &officialCore{app: app}

	if _, err := core.CreateProfile(context.Background(), "test", "secret"); err != nil {
		t.Fatal(err)
	}
	if !app.createdAutostart {
		t.Fatal("created Cwtch profile does not autostart")
	}
}

func TestOpenProfileStartsConnectionsForExistingProfile(t *testing.T) {
	profile := &testCwtchPeer{attributes: map[string]string{
		constants.Onion: "profile.onion",
	}}
	app := &testCwtchApplication{profile: profile, bus: event.NewEventManager()}
	core := &officialCore{
		app:    app,
		acn:    &testACN{progress: 100},
		events: make(chan Event, 1),
	}
	t.Cleanup(func() {
		core.mu.Lock()
		core.stopExpirySchedulerLocked()
		core.stopEventStreamLocked()
		core.mu.Unlock()
	})

	if _, err := core.OpenProfile(context.Background(), "profile-id"); err != nil {
		t.Fatal(err)
	}
	if profile.attributes[constants.PeerAutostart] != event.True {
		t.Fatalf("profile autostart = %q, want %q", profile.attributes[constants.PeerAutostart], event.True)
	}
	if app.configured != 1 {
		t.Fatalf("ConfigureConnections called %d times, want 1", app.configured)
	}
	if _, exists := profile.attributes[moireproto.PrivateKeyAttribute]; !exists {
		t.Fatal("profile did not persist its hybrid private key in encrypted Cwtch storage")
	}
	publicKey, err := moireproto.ParsePublicKey([]byte(profile.attributes[moireproto.PublicKeyAttribute]))
	if err != nil {
		t.Fatalf("profile did not publish a valid hybrid public key: %v", err)
	}
	if err := publicKey.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestExpirySchedulerDeletesExpiredSQLCipherMessages(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expiredAt := time.Now().Add(-time.Second).UnixMilli()
	futureAt := time.Now().Add(time.Minute).UnixMilli()
	profile := &testCwtchPeer{
		conversation: &model.Conversation{
			ID:       9,
			Handle:   cwtchtor.GetTorV3Hostname(publicKey),
			Accepted: true,
		},
		messages: []model.ConversationMessage{
			{ID: 1, Attr: map[string]string{moireproto.ExpirationAttribute: strconv.FormatInt(expiredAt, 10)}},
			{ID: 2, Attr: map[string]string{moireproto.ExpirationAttribute: strconv.FormatInt(futureAt, 10)}},
		},
	}
	core := &officialCore{events: make(chan Event, 1)}
	if err := core.loadExpiringMessages(profile); err != nil {
		t.Fatal(err)
	}
	if err := core.expireDueMessages(profile); err != nil {
		t.Fatal(err)
	}
	if len(profile.deletedIDs) != 1 || profile.deletedIDs[0] != 1 {
		t.Fatalf("deleted message IDs = %v, want [1]", profile.deletedIDs)
	}
	if len(profile.messages) != 1 || profile.messages[0].ID != 2 {
		t.Fatalf("remaining messages = %v, want only unexpired message 2", profile.messages)
	}
}

func TestIncomingHybridMessagesAreDecryptedAndChaffIsDropped(t *testing.T) {
	identity, err := moireproto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := identity.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	profile := &testCwtchPeer{}
	core := &officialCore{identity: identity}
	messageEnvelope, err := moireproto.SealMessage(publicKey, []byte("private message"))
	if err != nil {
		t.Fatal(err)
	}
	messageEvent := event.NewEvent(event.NewMessageFromPeer, map[event.Field]string{
		event.ConversationID: "7",
		event.Index:          "11",
		event.Data:           string(messageEnvelope),
	})
	filtered, err := core.processIncomingMessage(profile, identity, messageEvent)
	if err != nil {
		t.Fatal(err)
	}
	if filtered {
		t.Fatal("real message was filtered")
	}
	if profile.updatedKey != moireproto.PlaintextAttribute || profile.replacedBody != "private message" {
		t.Fatalf("persisted message attribute = (%q, %q), want encrypted local plaintext attribute", profile.updatedKey, profile.replacedBody)
	}

	chaffEnvelope, err := moireproto.SealChaff(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	chaffEvent := event.NewEvent(event.NewMessageFromPeer, map[event.Field]string{
		event.ConversationID: "7",
		event.Index:          "12",
		event.Data:           string(chaffEnvelope),
	})
	filtered, err = core.processIncomingMessage(profile, identity, chaffEvent)
	if err != nil {
		t.Fatal(err)
	}
	if !filtered || profile.deletedID != 12 || core.chaffFiltered != 1 {
		t.Fatalf("chaff filtering = (filtered %t, deleted %d, count %d)", filtered, profile.deletedID, core.chaffFiltered)
	}
}

func TestIncomingEphemeralMessagePersistsExpiryAndPlaintext(t *testing.T) {
	identity, err := moireproto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := identity.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	encodedPayload, expiresAt, err := moireproto.EncodeMessagePayload("temporary", 30, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := moireproto.SealMessage(publicKey, encodedPayload)
	if err != nil {
		t.Fatal(err)
	}
	profile := &testCwtchPeer{}
	core := &officialCore{identity: identity}
	messageEvent := event.NewEvent(event.NewMessageFromPeer, map[event.Field]string{
		event.ConversationID: "7",
		event.Index:          "13",
		event.Data:           string(envelope),
	})
	filtered, err := core.processIncomingMessage(profile, identity, messageEvent)
	if err != nil {
		t.Fatal(err)
	}
	if filtered {
		t.Fatal("unexpired message was filtered")
	}
	if profile.updatedAttributes[moireproto.PlaintextAttribute] != "temporary" {
		t.Fatalf("stored plaintext = %q", profile.updatedAttributes[moireproto.PlaintextAttribute])
	}
	if profile.updatedAttributes[moireproto.ExpirationAttribute] != strconv.FormatInt(expiresAt, 10) {
		t.Fatal("encrypted message expiry was not persisted")
	}
	if core.expiring[expiringMessageKey{conversationID: 7, messageID: 13}] != expiresAt {
		t.Fatal("message was not registered with expiry scheduler")
	}
}

func TestOutgoingMessageIsHybridEncryptedThenStoredAsLocalHistory(t *testing.T) {
	recipient, err := moireproto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipientKey, err := recipient.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	cwtchPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	contactAddress := cwtchtor.GetTorV3Hostname(cwtchPublicKey)
	profile := &testCwtchPeer{
		conversation: &model.Conversation{
			ID:       9,
			Handle:   contactAddress,
			Accepted: true,
		},
	}
	core := &officialCore{
		app:           &testCwtchApplication{},
		activeAddress: "sender",
		activePeer:    profile,
		peerKeys:      make(map[string]moireproto.PublicKey),
		peerKeyReady:  make(chan struct{}, 1),
	}
	profile.onKeyRequest = func() {
		go func() {
			time.Sleep(10 * time.Millisecond)
			core.protoMu.Lock()
			core.peerKeys[contactAddress] = recipientKey
			core.protoMu.Unlock()
			core.signalPeerKeyReady()
		}()
	}
	if err := core.SendMessage(context.Background(), 9, "secret text"); err != nil {
		t.Fatal(err)
	}
	if !moireproto.LooksLikeEnvelope([]byte(profile.sentBody)) {
		t.Fatal("Cwtch transport did not receive a fixed-size MOIRÉ envelope")
	}
	packetType, plaintext, err := moireproto.Open(recipient, []byte(profile.sentBody))
	if err != nil {
		t.Fatal(err)
	}
	if packetType != moireproto.MessagePacket || string(plaintext) != "secret text" {
		t.Fatalf("transport plaintext = (%q, %q)", packetType, plaintext)
	}
	if profile.updatedKey != moireproto.PlaintextAttribute || profile.replacedBody != "secret text" {
		t.Fatalf("local message history attribute = (%q, %q), want encrypted SQLCipher plaintext attribute", profile.updatedKey, profile.replacedBody)
	}
}

func TestOutgoingEphemeralMessageUsesEncryptedExpiryPayload(t *testing.T) {
	recipient, err := moireproto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipientKey, err := recipient.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	cwtchPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	contactAddress := cwtchtor.GetTorV3Hostname(cwtchPublicKey)
	profile := &testCwtchPeer{
		conversation: &model.Conversation{ID: 9, Handle: contactAddress, Accepted: true},
	}
	core := &officialCore{
		app:           &testCwtchApplication{},
		activeAddress: "sender",
		activePeer:    profile,
		peerKeys:      map[string]moireproto.PublicKey{contactAddress: recipientKey},
	}
	if err := core.SendEphemeralMessage(context.Background(), 9, "temporary", 30); err != nil {
		t.Fatal(err)
	}
	_, plaintext, err := moireproto.Open(recipient, []byte(profile.sentBody))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plaintext)
	body, expiresAt, err := moireproto.DecodeMessagePayload(plaintext, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if body != "temporary" || expiresAt <= time.Now().UnixMilli() {
		t.Fatalf("decoded expiring message = %q, %d", body, expiresAt)
	}
	if profile.updatedAttributes[moireproto.ExpirationAttribute] == "" {
		t.Fatal("sender did not persist message expiry in SQLCipher attributes")
	}
}

func TestCapturePeerKeyPinsFirstKeyAndRejectsReplacement(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	address := cwtchtor.GetTorV3Hostname(publicKey)
	profile := &testCwtchPeer{
		attributes: make(map[string]string),
		conversation: &model.Conversation{
			ID:       3,
			Handle:   address,
			Accepted: true,
		},
	}
	core := &officialCore{peerKeyReady: make(chan struct{}, 1)}
	firstIdentity, err := moireproto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	firstKey, err := firstIdentity.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := firstKey.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	keyEvent := event.NewEvent(event.NewRetValMessageFromPeer, map[event.Field]string{
		event.RemotePeer: address,
		event.Scope:      string(attr.PublicScope),
		event.Path:       string(attr.ProfileZone.ConstructZonedPath(moireproto.PublicKeyAttribute)),
		event.Exists:     "true",
		event.Data:       string(encodedKey),
	})
	if err := core.capturePeerKey(profile, keyEvent); err != nil {
		t.Fatal(err)
	}
	select {
	case <-core.peerKeyReady:
	default:
		t.Fatal("captured peer key did not notify pending sends")
	}
	pinned, exists := profile.attributes[peerKeyAttribute(address)]
	if !exists {
		t.Fatal("first peer key was not pinned")
	}
	var decoded moireproto.PublicKey
	if err := json.Unmarshal([]byte(pinned), &decoded); err != nil {
		t.Fatal(err)
	}

	secondIdentity, err := moireproto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	secondKey, err := secondIdentity.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err = secondKey.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	keyEvent.Data[event.Data] = string(encodedKey)
	if err := core.capturePeerKey(profile, keyEvent); err == nil {
		t.Fatal("changed peer key was accepted")
	}
}

func TestWaitForPeerKeyCompletesAfterExchangeEvent(t *testing.T) {
	identity, err := moireproto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := identity.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	core := &officialCore{
		peerKeys:     make(map[string]moireproto.PublicKey),
		peerKeyReady: make(chan struct{}, 1),
	}
	requested := make(chan struct{})
	profile := &testCwtchPeer{onKeyRequest: func() { close(requested) }}
	const address = "contact.onion"
	result := make(chan moireproto.PublicKey, 1)
	errs := make(chan error, 1)
	go func() {
		key, err := core.waitForPeerKey(context.Background(), profile, 4, address)
		if err != nil {
			errs <- err
			return
		}
		result <- key
	}()

	select {
	case <-requested:
	case <-time.After(time.Second):
		t.Fatal("send did not request the peer public key")
	}
	core.protoMu.Lock()
	core.peerKeys[address] = publicKey
	core.protoMu.Unlock()
	core.signalPeerKeyReady()

	select {
	case err := <-errs:
		t.Fatal(err)
	case key := <-result:
		encoded, err := key.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		want, err := publicKey.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if string(encoded) != string(want) {
			t.Fatal("key exchange returned a different peer key")
		}
	case <-time.After(time.Second):
		t.Fatal("send did not resume after the peer key exchange completed")
	}
}
