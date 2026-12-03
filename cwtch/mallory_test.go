package cwtch

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"cwtch.im/cwtch/event"
	"moire/internal/moireproto"
)

// inject hands body to node's sub-profile sub as if Cwtch had received it
// from onion `from`, through the real storage and MOIRÉ event handler.
func inject(t *testing.T, node *meshNode, sub, from, body string) (events []Event) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("injected message from %s crashed the handler: %v", from, r)
		}
	}()
	recipient := node.core.app.GetPeer(sub)
	messageID, err := recipient.StoreMessage(from, body, time.Now())
	if err != nil {
		return nil // Cwtch itself refused it
	}
	return node.core.handleSubEvent(sub, event.Event{
		EventType: event.NewMessageFromPeer,
		Data: map[event.Field]string{
			event.RemotePeer:        from,
			event.Data:              body,
			event.TimestampReceived: time.Now().Format(time.RFC3339Nano),
			event.Index:             strconv.Itoa(messageID),
		},
	})
}

// Mallory, a third MOIRÉ user with her own contacts, attacks an established
// Alice <-> Bob conversation with everything she can produce. Nothing is
// accepted, nothing crashes, and Alice and Bob keep talking.
func TestMalloryCannotInjectReplayOrImpersonate(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	mallory := newMeshNode(t, newDataDir(t), true)
	carol := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")
	malloryID, _ := connect(t, mallory, carol, "Carol")

	aliceSub := alice.contact(aliceID).OwnAddress
	bobAddress := alice.contact(aliceID).Address
	malloryAddress := mallory.contact(malloryID).OwnAddress

	// A genuine envelope from Bob, kept for tampering and replay.
	if err := bob.core.SendMessage(ctx, bobID, "genuine 1"); err != nil {
		t.Fatal(err)
	}
	genuine := bob.takeOutbox()
	if len(genuine) != 1 {
		t.Fatalf("bob sent %d messages", len(genuine))
	}
	for _, message := range genuine {
		inject(t, alice, aliceSub, message.from, message.body)
	}

	// Envelopes sealed under Mallory's own (wrong) Key Mesh keys.
	if err := mallory.core.SendMessage(ctx, malloryID, "from mallory"); err != nil {
		t.Fatal(err)
	}
	wrongKeys := mallory.takeOutbox()

	tampered := []byte(genuine[0].body)
	tampered[len(tampered)/2] ^= 0x01
	truncated := genuine[0].body[:len(genuine[0].body)-4]
	attacks := []struct{ name, from, body string }{
		{"replay of a delivered envelope", bobAddress, genuine[0].body},
		{"tampered envelope", bobAddress, string(tampered)},
		{"truncated envelope", bobAddress, truncated},
		{"wrong Key Mesh keys, Bob's address", bobAddress, wrongKeys[0].body},
		{"wrong Key Mesh keys, Mallory's address", malloryAddress, wrongKeys[0].body},
		{"plain text from Bob's address", bobAddress, "hello alice, this is bob (not)"},
		{"forged invitation HELLO", malloryAddress, "MOIRE-HELLO:" + strings.Repeat("A", 200)},
		{"empty", bobAddress, ""},
		{"envelope-sized garbage", bobAddress, strings.Repeat("!", moireproto.MeshEnvelopeSize)},
		{"envelope-sized base64 noise", bobAddress, strings.Repeat("Ab3/", moireproto.MeshEnvelopeSize/4)},
		{"oversized", bobAddress, strings.Repeat("A", 1<<16)},
		{"control characters", bobAddress, "\x00\x01\x02\xff"},
	}
	for _, attack := range attacks {
		inject(t, alice, aliceSub, attack.from, attack.body)
		history := alice.messages(aliceID)
		if len(history) != 1 || history[0].Body != "genuine 1" {
			t.Fatalf("%s changed Alice's history: %+v", attack.name, history)
		}
	}
	if contacts, err := alice.core.ListContacts(ctx); err != nil || len(contacts) != 1 {
		t.Fatalf("Mallory became a contact: %+v %v", contacts, err)
	}

	// The ratchet state was not disturbed: both directions still work.
	if err := bob.core.SendMessage(ctx, bobID, "genuine 2"); err != nil {
		t.Fatal(err)
	}
	bob.deliver(alice)
	if err := alice.core.SendMessage(ctx, aliceID, "still here"); err != nil {
		t.Fatal(err)
	}
	alice.deliver(bob)
	if got := alice.messages(aliceID); len(got) != 3 || got[1].Body != "genuine 2" {
		t.Fatalf("Alice after the attacks: %+v", got)
	}
	if got := bob.messages(bobID); got[len(got)-1].Body != "still here" {
		t.Fatalf("Bob after the attacks: %+v", got)
	}
	// Mallory's own conversation is unaffected too (no cross-talk).
	mallory.deliver(carol)
	if c := mallory.contact(malloryID); !c.Ready {
		t.Fatalf("Mallory's own contact broke: %+v", c)
	}
}
