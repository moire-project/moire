package cwtch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cwtch.im/cwtch/event"
	"cwtch.im/cwtch/protocol/connections"
	"git.openprivacy.ca/openprivacy/connectivity"
	cwtchtor "git.openprivacy.ca/openprivacy/connectivity/tor"
	"moire/internal/moireproto"
	"moire/privacy"
)

const duressTestPassword = "duress password 1234"

func newMarkedDataDir(t *testing.T) string {
	t.Helper()
	dir := newDataDir(t)
	if err := privacy.PrepareDataDirectory(dir); err != nil {
		t.Fatal(err)
	}
	if err := privacy.EnsureAccessGuard(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestDuressReplacesRealDataWithDecoyProfile(t *testing.T) {
	ctx := context.Background()
	dir := newMarkedDataDir(t)
	alice := newMeshNode(t, dir, true)
	bob := newMeshNode(t, newMarkedDataDir(t), true)
	aliceID, _ := connect(t, alice, bob, "Bob")
	if err := alice.core.SendMessage(ctx, aliceID, "the real secret"); err != nil {
		t.Fatal(err)
	}
	alice.deliver(bob)
	realRoot := alice.rootID
	realSub := alice.contact(aliceID).OwnAddress
	realDirectories := profileDirectories(dir)

	if err := alice.core.SetPanicPassword(ctx, "panic password 1234"); err != nil {
		t.Fatal(err)
	}
	for _, reused := range []string{meshTestPassword, "panic password 1234"} {
		if err := alice.core.SetDuressPassword(ctx, reused, privacy.DecoySettings{}); err == nil {
			t.Fatalf("duress password equal to %q was accepted", reused)
		}
	}
	if err := alice.core.SetDuressPassword(ctx, duressTestPassword, privacy.DecoySettings{
		ProfileName: "Ana", Contacts: []string{"Mama", "Ion"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := alice.core.SetPanicPassword(ctx, duressTestPassword); err == nil {
		t.Fatal("panic password equal to the duress password was accepted")
	}

	// The real password and wrong passwords never trigger duress.
	for _, password := range []string{meshTestPassword, "something else entirely"} {
		if _, triggered, err := alice.core.TriggerDuressIfMatches(ctx, password); err != nil || triggered {
			t.Fatalf("%q triggered duress: %v %v", password, triggered, err)
		}
	}
	if alice.core.app.GetPeer(realRoot) == nil {
		t.Fatal("real profile was touched by a non-duress password")
	}

	profiles, triggered, err := alice.core.TriggerDuressIfMatches(ctx, duressTestPassword)
	if err != nil || !triggered {
		t.Fatalf("duress was not triggered: %v %v", triggered, err)
	}
	if len(profiles) != 1 || profiles[0] == realRoot {
		t.Fatalf("profiles after duress = %v (real root %s)", profiles, realRoot)
	}

	// Real data is gone: profile directories, verifiers, addresses.
	for name := range realDirectories {
		if _, err := os.Stat(filepath.Join(dir, "profiles", name)); !os.IsNotExist(err) {
			t.Fatalf("real profile directory %s survived duress: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "panic-password.json")); !os.IsNotExist(err) {
		t.Fatal("panic verifier survived duress")
	}
	if _, err := os.Stat(filepath.Join(dir, "access.guard")); err != nil {
		t.Fatalf("a fresh access guard is missing after duress: %v", err)
	}
	if alice.core.app.GetPeer(realRoot) != nil || alice.core.app.GetPeer(realSub) != nil {
		t.Fatal("real profiles are still loaded")
	}
	assertNoPlaintext(t, dir, "the real secret")

	// The decoy opens and looks like an ordinary profile.
	info, err := alice.core.OpenProfile(ctx, profiles[0])
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "Ana" {
		t.Fatalf("decoy name = %q", info.Name)
	}
	contacts, err := alice.core.ListContacts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 2 || contacts[0].Label != "Mama" || contacts[1].Label != "Ion" {
		t.Fatalf("decoy contacts = %+v", contacts)
	}
	for _, contact := range contacts {
		if !contact.Ready || !contact.Accepted || contact.Status != stateActive || contact.SafetyNumber == "" ||
			contact.OwnAddress == "" || !cwtchtor.IsValidHostname(contact.Address) || contact.Invitation != "" {
			t.Fatalf("decoy contact does not look established: %+v", contact)
		}
		messages, err := alice.core.ListMessages(ctx, contact.ConversationID)
		if err != nil {
			t.Fatal(err)
		}
		if len(messages) < 3 {
			t.Fatalf("decoy history too short: %+v", messages)
		}
		outgoing, incoming := 0, 0
		for _, message := range messages {
			if message.Pending {
				t.Fatalf("decoy message is pending: %+v", message)
			}
			sent, err := time.Parse(time.RFC3339Nano, message.Timestamp)
			if err != nil || !sent.Before(time.Now().Add(-time.Hour)) {
				t.Fatalf("decoy message time %q is not in the past: %v", message.Timestamp, err)
			}
			if message.Outgoing {
				outgoing++
			} else {
				incoming++
			}
		}
		if outgoing == 0 || incoming == 0 {
			t.Fatalf("decoy history is one-sided: %+v", messages)
		}
	}

	// Same on-disk layout as a real profile: root + one sub-profile per
	// contact, each with its Key Mesh session file.
	decoyDirectories := profileDirectories(dir)
	if len(decoyDirectories) != 3 {
		t.Fatalf("decoy profile directories = %v", decoyDirectories)
	}
	sessions := 0
	for name := range decoyDirectories {
		if _, err := os.Stat(filepath.Join(dir, "profiles", name, sessionFileName)); err == nil {
			sessions++
		}
	}
	if sessions != 2 {
		t.Fatalf("decoy sub-profiles with a session file = %d, want 2", sessions)
	}

	// The duress password now simply unlocks the decoy; it does not fire again.
	if _, triggered, err := alice.core.TriggerDuressIfMatches(ctx, duressTestPassword); err != nil || triggered {
		t.Fatalf("duress fired twice: %v %v", triggered, err)
	}
	if roots, err := alice.core.LoadProfiles(ctx, duressTestPassword); err != nil || len(roots) != 1 {
		t.Fatalf("decoy does not unlock with the duress password: %v %v", roots, err)
	}
	// A decoy contact can be burned like any other.
	if err := alice.core.BurnIdentity(ctx, contacts[0].ConversationID); err != nil {
		t.Fatal(err)
	}
}

// assertNoPlaintext fails if any file under dir contains text in the clear.
func assertNoPlaintext(t *testing.T, dir, text string) {
	t.Helper()
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err == nil && strings.Contains(string(raw), text) {
			t.Fatalf("%s contains %q in the clear", path, text)
		}
		return nil
	})
}

func TestMessagesQueueWhileTorIsDownAndFlushInOrder(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")

	alice.core.torOffline.Store(true)
	for _, body := range []string{"first", "second", "third"} {
		if err := alice.core.SendMessage(ctx, aliceID, body); err != nil {
			t.Fatal(err)
		}
	}
	if sent := alice.takeOutbox(); len(sent) != 0 {
		t.Fatalf("%d messages left while Tor was down", len(sent))
	}
	pending := 0
	for _, message := range alice.messages(aliceID) {
		if message.Pending {
			pending++
			if !message.Outgoing || message.ID >= 0 {
				t.Fatalf("pending message %+v", message)
			}
		}
	}
	if pending != 3 {
		t.Fatalf("pending = %d, want 3", pending)
	}

	alice.core.torOffline.Store(false)
	alice.core.flushOutboxes()
	alice.deliver(bob)
	var received []string
	for _, message := range bob.messages(bobID) {
		if !message.Outgoing {
			received = append(received, message.Body)
		}
	}
	if strings.Join(received, ",") != "first,second,third" {
		t.Fatalf("received %v", received)
	}
	for _, message := range alice.messages(aliceID) {
		if message.Pending {
			t.Fatalf("message still pending after flush: %+v", message)
		}
	}
	if problems := bob.protocolErrors(); len(problems) != 0 {
		t.Fatalf("protocol errors: %v", problems)
	}
}

func TestUnreachableContactQueuesUntilAuthenticated(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")

	var reachable sync.Map
	alice.core.meshMu.Lock()
	alice.core.peerReachable = func(sp *subProfile, _ *vaultContact) bool {
		_, ok := reachable.Load(sp.onion)
		return ok
	}
	alice.core.meshMu.Unlock()
	if err := alice.core.SendMessage(ctx, aliceID, "while away"); err != nil {
		t.Fatal(err)
	}
	if sent := alice.takeOutbox(); len(sent) != 0 {
		t.Fatal("a message was handed to Cwtch for an unreachable contact")
	}
	contact := alice.contact(aliceID)
	reachable.Store(contact.OwnAddress, true)
	settleOverride.Store(int64(200 * time.Millisecond))
	defer settleOverride.Store(0)
	alice.core.handleSubEvent(contact.OwnAddress, event.Event{
		EventType: event.PeerStateChange,
		Data: map[event.Field]string{
			event.RemotePeer:      contact.Address,
			event.ConnectionState: connections.ConnectionStateName[connections.AUTHENTICATED],
		},
	})
	// Not on the freshly authenticated connection: Cwtch has not negotiated
	// its packet format yet and would drop a 6144-byte envelope.
	if sent := alice.takeOutbox(); len(sent) != 0 {
		t.Fatal("an envelope was sent before Cwtch's version negotiation")
	}
	alice.core.flushOutboxes() // a watchdog tick inside the window: still held
	if sent := alice.takeOutbox(); len(sent) != 0 {
		t.Fatal("an envelope was sent before Cwtch's version negotiation")
	}
	time.Sleep(250 * time.Millisecond)
	alice.core.flushOutboxes() // the next tick, once settled
	alice.deliver(bob)
	messages := bob.messages(bobID)
	if len(messages) == 0 || messages[len(messages)-1].Body != "while away" {
		t.Fatalf("bob received %+v", messages)
	}
}

func TestCoverRoundsSendOneUniformEnvelopePerContact(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")
	alice.core.roundDispatchWindow = 20 * time.Millisecond
	alice.core.coverMu.Lock()
	alice.core.coverEnabled = true // rounds without the background scheduler
	alice.core.coverMu.Unlock()

	runRound := func() []wireMessage {
		start := time.Now().Add(-roundPrepareBudget)
		packets, events := alice.core.prepareRound(ctx)
		for _, notification := range events {
			if notification.Type == "protocol_error" {
				t.Fatalf("round error: %v", notification.Error)
			}
		}
		alice.core.dispatchRound(ctx, start, packets)
		return alice.deliver(bob)
	}

	chaffRound := runRound()
	if len(chaffRound) != 1 {
		t.Fatalf("chaff round sent %d envelopes, want 1", len(chaffRound))
	}
	if err := alice.core.SendMessage(ctx, aliceID, "carried by a round"); err != nil {
		t.Fatal(err)
	}
	if sent := alice.takeOutbox(); len(sent) != 0 {
		t.Fatal("a real message bypassed the cover rounds")
	}
	messageRound := runRound()
	if len(messageRound) != 1 {
		t.Fatalf("message round sent %d envelopes, want 1", len(messageRound))
	}
	chaff, real := unwrapFromCwtch(chaffRound[0].body), unwrapFromCwtch(messageRound[0].body)
	if len(chaff) != moireproto.MeshEnvelopeSize || len(real) != moireproto.MeshEnvelopeSize ||
		len(chaffRound[0].body) != len(messageRound[0].body) {
		t.Fatalf("envelope sizes differ: chaff %d/%d, message %d/%d",
			len(chaff), len(chaffRound[0].body), len(real), len(messageRound[0].body))
	}
	found := false
	for _, message := range bob.messages(bobID) {
		if message.Body == "carried by a round" && !message.Outgoing {
			found = true
		}
	}
	if !found {
		t.Fatal("the round did not deliver the real message")
	}
	if problems := bob.protocolErrors(); len(problems) != 0 {
		t.Fatalf("protocol errors: %v", problems)
	}
	for _, message := range alice.messages(aliceID) {
		if message.Pending {
			t.Fatalf("message still pending: %+v", message)
		}
	}

	// Disabling cover traffic hands queued messages to the immediate path.
	if err := alice.core.SendMessage(ctx, aliceID, "queued before disabling"); err != nil {
		t.Fatal(err)
	}
	if err := alice.core.SetCoverTraffic(ctx, false); err != nil {
		t.Fatal(err)
	}
	alice.deliver(bob)
	last := bob.messages(bobID)
	if last[len(last)-1].Body != "queued before disabling" {
		t.Fatalf("queued message was not flushed when cover traffic was disabled: %+v", last[len(last)-1])
	}
}

func TestRandomDurationStaysInRange(t *testing.T) {
	seen := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		d, err := randomDuration(time.Second)
		if err != nil || d < 0 || d >= time.Second {
			t.Fatalf("randomDuration = %v, %v", d, err)
		}
		seen[d] = true
	}
	if len(seen) < 150 {
		t.Fatalf("jitter is not random enough: %d distinct values", len(seen))
	}
}

type scriptedACN struct {
	connectivity.ACN
	mu       sync.Mutex
	statuses []int
	restarts int
}

func (acn *scriptedACN) GetBootstrapStatus() (int, string) {
	acn.mu.Lock()
	defer acn.mu.Unlock()
	if len(acn.statuses) == 0 {
		return 100, "Done"
	}
	status := acn.statuses[0]
	acn.statuses = acn.statuses[1:]
	return status, "scripted"
}

func (acn *scriptedACN) Restart() {
	acn.mu.Lock()
	acn.restarts++
	acn.mu.Unlock()
}

func TestTorWatchdogReportsOutagesAndReconnects(t *testing.T) {
	core := &officialCore{events: make(chan Event, 64)}
	acn := &scriptedACN{statuses: []int{100, -2, -2, -2, -2, 50, 100}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		core.runTorWatchdog(ctx, acn, 2*time.Millisecond)
	}()
	var states []string
	deadline := time.After(5 * time.Second)
	for len(states) < 3 {
		select {
		case notification := <-core.events:
			if notification.Type == "tor_status" {
				states = append(states, notification.State)
			}
		case <-deadline:
			t.Fatalf("tor_status events = %v", states)
		}
	}
	cancel()
	<-done
	if strings.Join(states, ",") != "online,offline,online" {
		t.Fatalf("tor_status events = %v", states)
	}
	acn.mu.Lock()
	restarts := acn.restarts
	acn.mu.Unlock()
	if restarts != 1 {
		t.Fatalf("restarts = %d, want 1 (after three 'Tor down' ticks, then cooldown)", restarts)
	}
	if core.torOffline.Load() {
		t.Fatal("watchdog left Tor marked offline")
	}
}
