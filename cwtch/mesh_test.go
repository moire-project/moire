package cwtch

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	cwtchapp "cwtch.im/cwtch/app"
	"cwtch.im/cwtch/event"
	"cwtch.im/cwtch/peer"
	"cwtch.im/cwtch/settings"
	"git.openprivacy.ca/openprivacy/connectivity"
	"moire/internal/moireproto"
)

const meshTestPassword = "correct horse battery staple"

// offlineACN keeps Cwtch from opening any network listener in tests.
type offlineACN struct {
	connectivity.ACN
}

func (offlineACN) GetBootstrapStatus() (int, string) { return 0, "" }

// Listen returns a listener that accepts nothing until it is closed, so an
// engine told to listen behaves like a listening one without a socket.
func (offlineACN) Listen(connectivity.PrivateKey, int) (connectivity.ListenService, error) {
	return &idleListener{closed: make(chan struct{})}, nil
}

type idleListener struct {
	once   sync.Once
	closed chan struct{}
}

func (l *idleListener) AddressFull() string { return "offline:9878" }
func (l *idleListener) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}
func (l *idleListener) Close() { l.once.Do(func() { close(l.closed) }) }

type wireMessage struct {
	from, to, body string
}

// meshNode is one in-process MOIRÉ core with real, encrypted Cwtch profiles.
// Outgoing Cwtch messages are recorded on its outbox so tests can deliver
// them to another node exactly as the Cwtch engine would.
type meshNode struct {
	t      *testing.T
	core   *officialCore
	dir    string
	rootID string

	mu     sync.Mutex
	outbox []wireMessage
	// events emitted while processing delivered messages
	events []Event
}

func newMeshNode(t *testing.T, dir string, create bool) *meshNode {
	t.Helper()
	ctx := context.Background()
	globalSettings, err := settings.InitGlobalSettingsFile(dir, cwtchapp.DefactoPasswordForUnencryptedProfiles)
	if err != nil {
		t.Fatal(err)
	}
	acn := offlineACN{ACN: connectivity.NewLocalACN()}
	node := &meshNode{t: t, dir: dir}
	node.core = &officialCore{
		app:    cwtchapp.NewApp(acn, dir, globalSettings),
		acn:    acn,
		root:   dir,
		events: make(chan Event, 4096),
		// Test peers never connect through Cwtch; messages are relayed by
		// deliver(), so every contact counts as reachable.
		peerReachable: func(*subProfile, *vaultContact) bool { return true },
	}
	node.core.sendRaw = func(profile peer.CwtchPeer, conversationID int, body string) (int, error) {
		info, err := profile.GetConversationInfo(conversationID)
		if err != nil {
			return -1, err
		}
		messageID, err := profile.SendMessage(conversationID, body)
		node.mu.Lock()
		node.outbox = append(node.outbox, wireMessage{from: profile.GetOnion(), to: info.Handle, body: body})
		node.mu.Unlock()
		return messageID, err
	}
	events := node.core.events
	go func() {
		for notification := range events {
			if notification.Type == "protocol_error" {
				node.mu.Lock()
				node.events = append(node.events, notification)
				node.mu.Unlock()
			}
		}
	}()
	if create {
		node.rootID, err = node.core.CreateProfile(ctx, "root", meshTestPassword)
	} else {
		var roots []string
		roots, err = node.core.LoadProfiles(ctx, meshTestPassword)
		if err == nil && len(roots) != 1 {
			t.Fatalf("loaded root profiles = %v, want exactly one", roots)
		}
		if err == nil {
			node.rootID = roots[0]
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := node.core.OpenProfile(ctx, node.rootID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.stop)
	return node
}

func (node *meshNode) stop() {
	if node.core.app != nil {
		_ = node.core.Stop(context.Background())
	}
}

func (node *meshNode) takeOutbox() []wireMessage {
	node.mu.Lock()
	defer node.mu.Unlock()
	messages := node.outbox
	node.outbox = nil
	return messages
}

// deliver hands every message node sent to the recipient node, through the
// recipient's real Cwtch storage and MOIRÉ event handler. It returns the
// messages that were delivered.
func (node *meshNode) deliver(to *meshNode) []wireMessage {
	node.t.Helper()
	var delivered []wireMessage
	for _, message := range node.takeOutbox() {
		recipient := to.core.app.GetPeer(message.to)
		if recipient == nil {
			continue // e.g. a burned sub-profile: nobody listens there anymore
		}
		messageID, err := recipient.StoreMessage(message.from, message.body, time.Now())
		if err != nil {
			node.t.Fatalf("store relayed message: %v", err)
		}
		// Exactly the fields Cwtch's peer publishes for NewMessageFromPeer
		// (cwtch_peer.go): no conversation ID.
		emitted := to.core.handleSubEvent(message.to, event.Event{
			EventType: event.NewMessageFromPeer,
			Data: map[event.Field]string{
				event.RemotePeer:        message.from,
				event.Data:              message.body,
				event.TimestampReceived: time.Now().Format(time.RFC3339Nano),
				event.Index:             strconv.Itoa(messageID),
			},
		})
		to.mu.Lock()
		to.events = append(to.events, emitted...)
		to.mu.Unlock()
		delivered = append(delivered, message)
	}
	return delivered
}

func (node *meshNode) contact(id int) Contact {
	node.t.Helper()
	contacts, err := node.core.ListContacts(context.Background())
	if err != nil {
		node.t.Fatal(err)
	}
	for _, contact := range contacts {
		if contact.ConversationID == id {
			return contact
		}
	}
	node.t.Fatalf("contact %d not found in %+v", id, contacts)
	return Contact{}
}

func (node *meshNode) messages(id int) []Message {
	node.t.Helper()
	messages, err := node.core.ListMessages(context.Background(), id)
	if err != nil {
		node.t.Fatal(err)
	}
	return messages
}

// connect runs the full invitation handshake between inviter and invitee and
// returns both contact IDs.
func connect(t *testing.T, inviter, invitee *meshNode, label string) (int, int) {
	t.Helper()
	ctx := context.Background()
	code, inviterID, err := inviter.core.CreateInvitation(ctx, label)
	if err != nil {
		t.Fatal(err)
	}
	inviteeID, err := invitee.core.AcceptInvitation(ctx, code, "inviter")
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 4; round++ {
		invitee.deliver(inviter)
		inviter.deliver(invitee)
	}
	if !inviter.contact(inviterID).Ready || !invitee.contact(inviteeID).Ready {
		t.Fatalf("handshake incomplete: inviter %+v invitee %+v", inviter.contact(inviterID), invitee.contact(inviteeID))
	}
	return inviterID, inviteeID
}

func newDataDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestInvitationHandshakeCreatesIsolatedSubProfilesAndKeyMeshChat(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)

	code, aliceID, err := alice.core.CreateInvitation(ctx, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	invited := alice.contact(aliceID)
	if invited.Status != stateInvited || invited.Invitation != code || invited.Ready {
		t.Fatalf("pending invitation = %+v", invited)
	}
	invitation, err := moireproto.ParseInvitation(code)
	if err != nil {
		t.Fatal(err)
	}
	if invitation.Address == alice.rootID || invited.OwnAddress != invitation.Address {
		t.Fatal("the invitation must point at a dedicated sub-profile, not the root profile")
	}

	bobID, err := bob.core.AcceptInvitation(ctx, code, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if c := bob.contact(bobID); c.Status != stateConnecting || c.Ready || c.OwnAddress == bob.rootID {
		t.Fatalf("accepted invitation = %+v", c)
	}

	hello := bob.deliver(alice)
	if len(hello) != 1 || !strings.HasPrefix(unwrapFromCwtch(hello[0].body), "MOIRE-HELLO/1:") {
		t.Fatalf("invitee sent %d messages, want one hello", len(hello))
	}
	if c := alice.contact(aliceID); c.Status != stateActive || c.Address != hello[0].from || c.Ready || c.Invitation != "" {
		t.Fatalf("inviter after hello = %+v", c)
	}
	alice.deliver(bob) // hello-ack
	if c := bob.contact(bobID); c.Status != stateActive || !c.Ready {
		t.Fatalf("invitee after ack = %+v", c)
	}
	bob.deliver(alice) // Key Mesh control packet
	alice.deliver(bob) // inviter's confirmation
	if c := alice.contact(aliceID); !c.Ready {
		t.Fatalf("inviter cannot send after the handshake: %+v", c)
	}

	if err := bob.core.SendMessage(ctx, bobID, "hi alice"); err != nil {
		t.Fatal(err)
	}
	wire := bob.deliver(alice)
	if err := alice.core.SendMessage(ctx, aliceID, "hi bob"); err != nil {
		t.Fatal(err)
	}
	if err := alice.core.SendEphemeralMessage(ctx, aliceID, "gone soon", 30); err != nil {
		t.Fatal(err)
	}
	wire = append(wire, alice.deliver(bob)...)
	for _, message := range wire {
		if !moireproto.LooksLikeMeshEnvelope([]byte(unwrapFromCwtch(message.body))) {
			t.Fatalf("a chat message left the device without Key Mesh encryption: %.40q", message.body)
		}
		// The plaintexts contain spaces, which base64 envelopes never do.
		for _, plaintext := range []string{"hi alice", "hi bob", "gone soon"} {
			if strings.Contains(message.body, plaintext) {
				t.Fatalf("plaintext %q is visible on the wire", plaintext)
			}
		}
		if len(message.body) != len(wire[0].body) {
			t.Fatal("wire messages differ in size")
		}
	}

	aliceMessages := alice.messages(aliceID)
	bobMessages := bob.messages(bobID)
	if len(aliceMessages) != 3 || aliceMessages[0].Body != "hi alice" || aliceMessages[0].Outgoing ||
		!aliceMessages[1].Outgoing || aliceMessages[1].Body != "hi bob" {
		t.Fatalf("alice history = %+v", aliceMessages)
	}
	if len(bobMessages) != 3 || !bobMessages[0].Outgoing || bobMessages[1].Body != "hi bob" ||
		bobMessages[2].Body != "gone soon" || bobMessages[2].ExpiresAt == 0 {
		t.Fatalf("bob history = %+v", bobMessages)
	}

	aliceSafety, bobSafety := alice.contact(aliceID).SafetyNumber, bob.contact(bobID).SafetyNumber
	if aliceSafety == "" || aliceSafety != bobSafety {
		t.Fatalf("safety numbers differ: %q vs %q", aliceSafety, bobSafety)
	}
	roots, err := alice.core.ListProfiles(ctx)
	if err != nil || len(roots) != 1 || roots[0] != alice.rootID {
		t.Fatalf("sub-profiles leaked into the profile list: %v, %v", roots, err)
	}
	if len(alice.core.app.ListAllProfiles()) != 2 {
		t.Fatalf("alice should hold the root profile plus one contact sub-profile")
	}
}

func TestEachContactGetsItsOwnOnionAddress(t *testing.T) {
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	carol := newMeshNode(t, newDataDir(t), true)
	aliceBob, _ := connect(t, alice, bob, "Bob")
	aliceCarol, _ := connect(t, alice, carol, "Carol")
	toBob, toCarol := alice.contact(aliceBob).OwnAddress, alice.contact(aliceCarol).OwnAddress
	if toBob == "" || toBob == toCarol || toBob == alice.rootID || toCarol == alice.rootID {
		t.Fatalf("contacts share an address: bob sees %q, carol sees %q, root %q", toBob, toCarol, alice.rootID)
	}
}

func TestInvitationCannotBeReused(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	carol := newMeshNode(t, newDataDir(t), true)

	code, aliceID, err := alice.core.CreateInvitation(ctx, "first")
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := bob.core.AcceptInvitation(ctx, code, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	carolID, err := carol.core.AcceptInvitation(ctx, code, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.core.AcceptInvitation(ctx, code, "again"); err == nil {
		t.Fatal("the same device accepted one invitation twice")
	}
	if _, err := alice.core.AcceptInvitation(ctx, code, "self"); err == nil {
		t.Fatal("the inviter accepted its own invitation")
	}

	bob.deliver(alice)   // bob uses the invitation first
	carol.deliver(alice) // carol presents the same, valid token afterwards
	if replies := alice.takeOutbox(); len(replies) != 1 {
		t.Fatalf("inviter sent %d replies, want exactly one ack (to bob)", len(replies))
	} else {
		alice.mu.Lock()
		alice.outbox = replies
		alice.mu.Unlock()
	}
	alice.deliver(bob)
	alice.deliver(carol)
	if c := carol.contact(carolID); c.Status != stateConnecting || c.Ready {
		t.Fatalf("second user of a consumed invitation got in: %+v", c)
	}
	contacts, err := alice.core.ListContacts(ctx)
	if err != nil || len(contacts) != 1 || contacts[0].ConversationID != aliceID ||
		contacts[0].Address != bob.contact(bobID).OwnAddress {
		t.Fatalf("inviter contacts after reuse attempt = %+v, %v", contacts, err)
	}
	if contacts[0].Invitation != "" {
		t.Fatal("a consumed invitation is still offered")
	}

	// A re-sent hello from the legitimate invitee stays harmless.
	bobSP := bob.contact(bobID).OwnAddress
	carol.core.handleSubEvent(carol.contact(carolID).OwnAddress, event.Event{
		EventType: event.PeerStateChange,
		Data: map[event.Field]string{
			event.RemotePeer:      contacts[0].OwnAddress,
			event.ConnectionState: "Authenticated",
		},
	})
	carol.deliver(alice) // carol retries: still rejected
	if c := alice.contact(aliceID); c.Address != bobSP {
		t.Fatalf("a retry let another peer replace the contact: %+v", c)
	}
}

func TestBurnIdentityDestroysOnlyThatContact(t *testing.T) {
	ctx := context.Background()
	aliceDir := newDataDir(t)
	alice := newMeshNode(t, aliceDir, true)
	bob := newMeshNode(t, newDataDir(t), true)
	dave := newMeshNode(t, newDataDir(t), true)
	aliceBob, bobAlice := connect(t, alice, bob, "Bob")
	aliceDave, daveAlice := connect(t, alice, dave, "Dave")

	if err := bob.core.SendMessage(ctx, bobAlice, "before burn"); err != nil {
		t.Fatal(err)
	}
	bob.deliver(alice)
	burnedAddress := alice.contact(aliceBob).OwnAddress
	alice.core.meshMu.Lock()
	burnedDirectory := alice.core.mesh.vault.byID(aliceBob).Directory
	alice.core.meshMu.Unlock()
	if burnedDirectory == "" {
		t.Fatal("sub-profile directory was not recorded")
	}

	if err := alice.core.BurnIdentity(ctx, aliceBob); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(aliceDir, "profiles", burnedDirectory)); !os.IsNotExist(err) {
		t.Fatalf("burned sub-profile directory still exists: %v", err)
	}
	if alice.core.app.GetPeer(burnedAddress) != nil {
		t.Fatal("burned sub-profile is still loaded (its onion service could still answer)")
	}
	contacts, err := alice.core.ListContacts(ctx)
	if err != nil || len(contacts) != 1 || contacts[0].ConversationID != aliceDave {
		t.Fatalf("contacts after burn = %+v, %v", contacts, err)
	}
	if _, err := alice.core.ListMessages(ctx, aliceBob); err == nil {
		t.Fatal("history of the burned contact is still readable")
	}
	if err := alice.core.BurnIdentity(ctx, aliceBob); err == nil {
		t.Fatal("burning the same identity twice succeeded")
	}

	// Bob can no longer reach anyone: nothing listens at the burned address.
	if err := bob.core.SendMessage(ctx, bobAlice, "after burn"); err != nil {
		t.Fatal(err)
	}
	if delivered := bob.deliver(alice); len(delivered) != 0 {
		t.Fatal("a message reached the burned identity")
	}

	// Dave is unaffected.
	if err := dave.core.SendMessage(ctx, daveAlice, "still here"); err != nil {
		t.Fatal(err)
	}
	dave.deliver(alice)
	if messages := alice.messages(aliceDave); len(messages) != 1 || messages[0].Body != "still here" {
		t.Fatalf("other contact's history = %+v", messages)
	}

	// After a restart the burned identity is gone for good, and the Key Mesh
	// with Dave continues from its persisted state.
	alice.stop()
	reopened := newMeshNode(t, aliceDir, false)
	if reopened.core.app.GetPeer(burnedAddress) != nil {
		t.Fatal("burned sub-profile came back after a restart")
	}
	contacts, err = reopened.core.ListContacts(ctx)
	if err != nil || len(contacts) != 1 || contacts[0].ConversationID != aliceDave || !contacts[0].Ready {
		t.Fatalf("contacts after restart = %+v, %v", contacts, err)
	}
	if err := reopened.core.SendMessage(ctx, aliceDave, "after restart"); err != nil {
		t.Fatal(err)
	}
	reopened.deliver(dave)
	if messages := dave.messages(daveAlice); messages[len(messages)-1].Body != "after restart" {
		t.Fatalf("dave history after alice restarted = %+v", messages)
	}
}

func TestConcurrentMeshTrafficIsRaceFree(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")

	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if err := bob.core.SendMessage(ctx, bobID, "concurrent"); err != nil {
					t.Error(err)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if _, err := alice.core.ListContacts(ctx); err != nil {
					t.Error(err)
				}
				if _, err := alice.core.ListMessages(ctx, aliceID); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			bob.deliver(alice)
			time.Sleep(5 * time.Millisecond)
		}
	}()
	wg.Wait()
	bob.deliver(alice)
	if messages := alice.messages(aliceID); len(messages) != 20 {
		t.Fatalf("alice received %d messages, want 20", len(messages))
	}
}

func TestHandshakeRetryRecoversLostMessages(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	code, aliceID, err := alice.core.CreateInvitation(ctx, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := bob.core.AcceptInvitation(ctx, code, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	later := func() time.Time { clock = clock.Add(time.Hour); return clock }
	bob.takeOutbox() // the first HELLO is lost (peer offline / connection replaced)
	if alice.deliver(bob); alice.contact(aliceID).Status != stateInvited {
		t.Fatal("invitation consumed without a HELLO")
	}

	bob.core.retryHandshakes(later())
	bob.deliver(alice)
	alice.deliver(bob) // HELLO-ACK
	if c := bob.contact(bobID); c.Status != stateActive || !c.Ready {
		t.Fatalf("invitee after retried HELLO = %+v", c)
	}
	bob.takeOutbox() // the Key Mesh confirmation is lost too
	if alice.contact(aliceID).Ready {
		t.Fatal("inviter became ready without the confirmation")
	}

	bob.core.retryHandshakes(later())
	bob.deliver(alice)
	alice.deliver(bob)
	if !alice.contact(aliceID).Ready {
		t.Fatal("retried confirmation did not complete the handshake")
	}
	// Once confirmed, retries stop.
	bob.core.retryHandshakes(later())
	if pending := bob.takeOutbox(); len(pending) != 0 {
		t.Fatalf("handshake retries continued after completion: %d messages", len(pending))
	}
	if err := alice.core.SendMessage(ctx, aliceID, "works"); err != nil {
		t.Fatal(err)
	}
	alice.deliver(bob)
	if messages := bob.messages(bobID); len(messages) != 1 || messages[0].Body != "works" {
		t.Fatalf("bob history = %+v", messages)
	}
}

func TestHandshakeRetriesBackOffAndStopAfterTheCap(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	code, _, err := alice.core.CreateInvitation(ctx, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := bob.core.AcceptInvitation(ctx, code, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	bobSub := bob.contact(bobID).OwnAddress
	inviter := bob.contact(bobID).Address
	sent := len(bob.takeOutbox()) // initial HELLO (attempt 1)

	// An inviter that never answers (offline, or it rejected us). A flapping
	// connection must not bypass the backoff.
	now := time.Now()
	for i := 0; i < 50; i++ {
		bob.core.handleSubEvent(bobSub, event.Event{
			EventType: event.PeerStateChange,
			Data: map[event.Field]string{
				event.RemotePeer:      inviter,
				event.ConnectionState: "Authenticated",
			},
		})
		bob.core.retryHandshakes(now)
	}
	sent += len(bob.takeOutbox())
	if sent != 1 {
		t.Fatalf("%d HELLOs sent within the first backoff window, want 1", sent)
	}

	// Walk far into the future: the total is capped and the delay grows.
	var gaps []time.Duration
	last := now
	for step := 0; step < 2000; step++ {
		now = now.Add(time.Minute)
		bob.core.retryHandshakes(now)
		if n := len(bob.takeOutbox()); n > 0 {
			sent += n
			gaps = append(gaps, now.Sub(last))
			last = now
		}
	}
	if sent != handshakeMaxAttempts {
		t.Fatalf("sent %d HELLOs in total, want the cap of %d", sent, handshakeMaxAttempts)
	}
	if gaps[0] >= gaps[3] || gaps[len(gaps)-1] > handshakeBackoffMax+time.Minute {
		t.Fatalf("retry gaps do not back off within bounds: %v", gaps)
	}
	if status := bob.contact(bobID).Status; status != "stalled" {
		t.Fatalf("status after the retry cap = %q, want stalled", status)
	}
	bob.core.retryHandshakes(now.Add(24 * time.Hour))
	if n := len(bob.takeOutbox()); n != 0 {
		t.Fatalf("%d HELLOs sent after the cap", n)
	}
}

func TestBoundSubProfilesBlockUnknownPeers(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	code, aliceID, err := alice.core.CreateInvitation(ctx, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	aliceSub := alice.contact(aliceID).OwnAddress
	blocks := event.NewQueue()
	defer blocks.Shutdown()
	alice.core.app.GetEventBus(aliceSub).Subscribe(event.BlockUnknownPeers, blocks)

	// An unused invitation must stay reachable by its (unknown) invitee.
	alice.core.handleSubEvent(aliceSub, event.NewEventList(event.ProtocolEngineCreated))
	if blocks.Len() != 0 {
		t.Fatal("an unused invitation blocks unknown peers")
	}
	if _, err := bob.core.AcceptInvitation(ctx, code, "Alice"); err != nil {
		t.Fatal(err)
	}
	bob.deliver(alice)
	waitForQueue(t, blocks, 1)
	// Re-applied whenever Cwtch recreates the engine (e.g. Tor reconnects).
	alice.core.handleSubEvent(aliceSub, event.NewEventList(event.ProtocolEngineCreated))
	waitForQueue(t, blocks, 2)
}

func waitForQueue(t *testing.T, queue event.Queue, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for queue.Len() < want {
		if time.Now().After(deadline) {
			t.Fatalf("queue has %d events, want %d", queue.Len(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRedeliveredEnvelopesAreDroppedSilently(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")
	if err := bob.core.SendMessage(ctx, bobID, "once"); err != nil {
		t.Fatal(err)
	}
	wire := bob.takeOutbox()
	bob.mu.Lock()
	bob.outbox = append(append([]wireMessage(nil), wire...), wire...) // Cwtch resend
	bob.mu.Unlock()

	sub := alice.contact(aliceID).OwnAddress
	recipient := alice.core.app.GetPeer(sub)
	var events []Event
	for _, message := range bob.takeOutbox() {
		messageID, err := recipient.StoreMessage(message.from, message.body, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, alice.core.handleSubEvent(sub, event.Event{
			EventType: event.NewMessageFromPeer,
			Data: map[event.Field]string{
				event.RemotePeer: message.from,
				event.Data:       message.body,
				event.Index:      strconv.Itoa(messageID),
			},
		})...)
	}
	for _, notification := range events {
		if notification.Type == "protocol_error" {
			t.Fatalf("a re-delivered message raised an error: %s", notification.Error)
		}
	}
	if messages := alice.messages(aliceID); len(messages) != 1 || messages[0].Body != "once" {
		t.Fatalf("history after re-delivery = %+v", messages)
	}
}

// sendChaff runs one cover-traffic step for a contact, exactly as the cover
// scheduler does once the contact is online.
func (node *meshNode) sendChaff(contactID int) error {
	node.core.meshMu.Lock()
	defer node.core.meshMu.Unlock()
	m := node.core.mesh
	contact := m.vault.byID(contactID)
	return node.core.sendChaffLocked(m, m.subs[contact.SubProfile], contact.ID, contact.ConversationID)
}

func (node *meshNode) protocolErrors() []string {
	node.mu.Lock()
	defer node.mu.Unlock()
	var errors []string
	for _, notification := range node.events {
		if notification.Type == "protocol_error" {
			errors = append(errors, notification.Error)
		}
	}
	return errors
}

// Regression: cover traffic and real messages running at the same time on
// the same contact must never fail with "persist Key Mesh session", on the
// sending or the receiving side.
func TestCoverTrafficAndMessagesShareOneSessionConcurrently(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")

	const rounds = 15
	var wg sync.WaitGroup
	errs := make(chan error, 8*rounds)
	run := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				if err := fn(); err != nil {
					errs <- err
				}
			}
		}()
	}
	run(func() error { return bob.core.SendMessage(ctx, bobID, "from bob") })
	run(func() error { return bob.sendChaff(bobID) })
	run(func() error { return alice.core.SendMessage(ctx, aliceID, "from alice") })
	run(func() error { return alice.sendChaff(aliceID) })
	run(func() error { bob.deliver(alice); return nil })
	run(func() error { alice.deliver(bob); return nil })
	run(func() error { _, err := alice.core.ListMessages(ctx, aliceID); return err })
	run(func() error { _, err := bob.core.ListContacts(ctx); return err })
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent operation failed: %v", err)
	}
	for round := 0; round < 4; round++ {
		bob.deliver(alice)
		alice.deliver(bob)
	}
	for _, node := range []*meshNode{alice, bob} {
		if problems := node.protocolErrors(); len(problems) != 0 {
			t.Fatalf("protocol errors: %v", problems)
		}
	}
	count := func(messages []Message, body string) int {
		n := 0
		for _, message := range messages {
			if message.Body == body && !message.Outgoing {
				n++
			}
		}
		return n
	}
	if n := count(alice.messages(aliceID), "from bob"); n != rounds {
		t.Fatalf("alice received %d of %d messages", n, rounds)
	}
	if n := count(bob.messages(bobID), "from alice"); n != rounds {
		t.Fatalf("bob received %d of %d messages", n, rounds)
	}
	alice.core.coverMu.RLock()
	filtered := alice.core.chaffFiltered
	alice.core.coverMu.RUnlock()
	if filtered != rounds {
		t.Fatalf("alice filtered %d chaff packets, want %d", filtered, rounds)
	}
}

// deliverViaCwtch hands messages to the recipient exactly like the Cwtch
// engine does: as NewMessageFromPeerEngine on the sub-profile's event bus.
// Cwtch's own goroutine then stores the message, runs its extensions and
// publishes NewMessageFromPeer to MOIRÉ's forwarder, concurrently with
// everything else.
func (node *meshNode) deliverViaCwtch(to *meshNode) int {
	delivered := 0
	for _, message := range node.takeOutbox() {
		if to.core.app.GetPeer(message.to) == nil {
			continue
		}
		to.core.app.GetEventBus(message.to).Publish(event.NewEvent(event.NewMessageFromPeerEngine, map[event.Field]string{
			event.TimestampReceived: time.Now().Format(time.RFC3339Nano),
			event.RemotePeer:        message.from,
			event.Data:              message.body,
		}))
		delivered++
	}
	return delivered
}

func TestCoverTrafficAndMessagesThroughCwtchEventPipeline(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")

	const rounds = 40
	var wg sync.WaitGroup
	errs := make(chan error, 8*rounds)
	run := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				if err := fn(); err != nil {
					errs <- err
				}
			}
		}()
	}
	run(func() error { return bob.core.SendMessage(ctx, bobID, "from bob") })
	run(func() error { return bob.sendChaff(bobID) })
	run(func() error { return alice.core.SendMessage(ctx, aliceID, "from alice") })
	run(func() error { return alice.sendChaff(aliceID) })
	run(func() error { bob.deliverViaCwtch(alice); return nil })
	run(func() error { alice.deliverViaCwtch(bob); return nil })
	run(func() error { _, err := alice.core.ListMessages(ctx, aliceID); return err })
	run(func() error { _, err := bob.core.ListMessages(ctx, bobID); return err })
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent operation failed: %v", err)
	}
	bob.deliverViaCwtch(alice)
	alice.deliverViaCwtch(bob)
	count := func(node *meshNode, id int, body string) int {
		n := 0
		for _, message := range node.messages(id) {
			if message.Body == body && !message.Outgoing {
				n++
			}
		}
		return n
	}
	deadline := time.Now().Add(15 * time.Second)
	for count(alice, aliceID, "from bob") < rounds || count(bob, bobID, "from alice") < rounds {
		if time.Now().After(deadline) {
			t.Fatalf("delivered: alice %d/%d, bob %d/%d", count(alice, aliceID, "from bob"), rounds, count(bob, bobID, "from alice"), rounds)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, node := range []*meshNode{alice, bob} {
		if problems := node.protocolErrors(); len(problems) != 0 {
			t.Fatalf("protocol errors: %v", problems)
		}
	}
}
