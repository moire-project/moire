package moireproto

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
)

type meshPair struct {
	initiator, responder *Session
}

func newMeshPair(t *testing.T) meshPair {
	t.Helper()
	initiatorIdentity, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	responderIdentity, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	initiatorKey, _ := initiatorIdentity.PublicKey()
	responderKey, _ := responderIdentity.PublicKey()
	invitation, err := NewInvitation(strings.Repeat("b", 56))
	if err != nil {
		t.Fatal(err)
	}
	secretA, err := BootstrapSecret(invitation.Token, "alice", "bob", initiatorKey, responderKey)
	if err != nil {
		t.Fatal(err)
	}
	secretB, err := BootstrapSecret(invitation.Token, "alice", "bob", initiatorKey, responderKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secretA, secretB) {
		t.Fatal("bootstrap secrets differ")
	}
	initiator, err := NewInitiatorSession(secretA, initiatorIdentity, responderKey)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewResponderSession(secretB, responderIdentity)
	if err != nil {
		t.Fatal(err)
	}
	return meshPair{initiator: initiator, responder: responder}
}

func mustSeal(t *testing.T, session *Session, body string) []byte {
	t.Helper()
	envelope, err := session.Seal(MessagePacket, []byte(body))
	if err != nil {
		t.Fatalf("seal %q: %v", body, err)
	}
	if len(envelope) != MeshEnvelopeSize || !LooksLikeMeshEnvelope(envelope) {
		t.Fatalf("envelope size = %d, want %d", len(envelope), MeshEnvelopeSize)
	}
	return envelope
}

func mustOpen(t *testing.T, session *Session, envelope []byte, want string) {
	t.Helper()
	packetType, body, err := session.Open(envelope)
	if err != nil {
		t.Fatalf("open %q: %v", want, err)
	}
	if packetType != MessagePacket || string(body) != want {
		t.Fatalf("opened %s %q, want msg %q", packetType, body, want)
	}
}

func TestKeyMeshConversationAcrossManyTurns(t *testing.T) {
	pair := newMeshPair(t)
	if pair.responder.CanSend() {
		t.Fatal("responder must not send before the initiator's first envelope")
	}
	if _, err := pair.responder.Seal(MessagePacket, []byte("too early")); !errors.Is(err, ErrSessionNotReady) {
		t.Fatalf("early responder seal = %v, want ErrSessionNotReady", err)
	}
	for turn := 0; turn < 6; turn++ {
		for i := 0; i < 3; i++ {
			body := "from initiator " + string(rune('a'+turn)) + string(rune('0'+i))
			mustOpen(t, pair.responder, mustSeal(t, pair.initiator, body), body)
		}
		body := "reply " + string(rune('a'+turn))
		mustOpen(t, pair.initiator, mustSeal(t, pair.responder, body), body)
	}
}

func TestKeyMeshRotatesKeysOnEveryMessageAndEveryTurn(t *testing.T) {
	pair := newMeshPair(t)
	first := mustSeal(t, pair.initiator, "same")
	second := mustSeal(t, pair.initiator, "same")
	headerOf := func(envelope []byte) meshHeader {
		raw, err := decodeMeshEnvelope(envelope)
		if err != nil {
			t.Fatal(err)
		}
		header, err := parseMeshHeader(raw[:meshHeaderSize])
		if err != nil {
			t.Fatal(err)
		}
		return header
	}
	h1, h2 := headerOf(first), headerOf(second)
	if h1.n != 0 || h2.n != 1 {
		t.Fatalf("message numbers = %d, %d; want 0, 1", h1.n, h2.n)
	}
	if bytes.Equal(first, second) {
		t.Fatal("identical plaintexts produced identical envelopes")
	}
	mustOpen(t, pair.responder, first, "same")
	mustOpen(t, pair.responder, second, "same")

	reply := mustSeal(t, pair.responder, "reply")
	mustOpen(t, pair.initiator, reply, "reply")
	third := mustSeal(t, pair.initiator, "next turn")
	h3, hr := headerOf(third), headerOf(reply)
	if bytes.Equal(h3.pub, h1.pub) || bytes.Equal(hr.pub, h1.pub) {
		t.Fatal("hybrid ratchet key was not replaced when the speaker changed")
	}
	if bytes.Equal(h3.ct, h1.ct) {
		t.Fatal("ML-KEM encapsulation was reused across epochs")
	}
	if h3.n != 0 || h3.prevN != 2 {
		t.Fatalf("new epoch header n=%d pn=%d; want n=0 pn=2", h3.n, h3.prevN)
	}
	mustOpen(t, pair.responder, third, "next turn")
}

func TestKeyMeshForwardSecrecyRejectsReplayAndOldKeys(t *testing.T) {
	pair := newMeshPair(t)
	envelope := mustSeal(t, pair.initiator, "secret")
	mustOpen(t, pair.responder, envelope, "secret")

	if _, _, err := pair.responder.Open(envelope); err == nil {
		t.Fatal("the same envelope was decrypted twice")
	}
	// A state captured after the message cannot decrypt it either.
	snapshot, err := pair.responder.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UnmarshalSession(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := restored.Open(envelope); err == nil {
		t.Fatal("a later session snapshot decrypted an earlier message")
	}
	// Destroy wipes everything.
	pair.initiator.Destroy()
	if pair.initiator.rootKey != nil || pair.initiator.self != nil || pair.initiator.CanSend() {
		t.Fatal("Destroy left key material in the session")
	}
}

func TestKeyMeshOutOfOrderAndLateMessagesAcrossEpochs(t *testing.T) {
	pair := newMeshPair(t)
	a0 := mustSeal(t, pair.initiator, "a0")
	a1 := mustSeal(t, pair.initiator, "a1")
	a2 := mustSeal(t, pair.initiator, "a2")
	mustOpen(t, pair.responder, a2, "a2") // skips a0, a1
	mustOpen(t, pair.initiator, mustSeal(t, pair.responder, "b0"), "b0")
	a3 := mustSeal(t, pair.initiator, "a3") // new epoch
	mustOpen(t, pair.responder, a3, "a3")
	mustOpen(t, pair.responder, a0, "a0") // late, from the previous epoch
	mustOpen(t, pair.responder, a1, "a1")
	if _, _, err := pair.responder.Open(a1); err == nil {
		t.Fatal("a skipped message key was usable twice")
	}
}

func TestKeyMeshRejectsTamperingWithoutChangingState(t *testing.T) {
	pair := newMeshPair(t)
	envelope := mustSeal(t, pair.initiator, "intact")
	before, _ := pair.responder.Marshal()

	for _, offset := range []int{len(MeshEnvelopePrefix) + 10, len(envelope) - 10} {
		tampered := append([]byte(nil), envelope...)
		if tampered[offset] == 'A' {
			tampered[offset] = 'B'
		} else {
			tampered[offset] = 'A'
		}
		if _, _, err := pair.responder.Open(tampered); err == nil {
			t.Fatalf("tampered envelope (offset %d) was accepted", offset)
		}
	}
	after, _ := pair.responder.Marshal()
	if !bytes.Equal(before, after) {
		t.Fatal("a rejected envelope changed the session state")
	}
	mustOpen(t, pair.responder, envelope, "intact")
}

func TestKeyMeshPersistsAcrossMarshal(t *testing.T) {
	pair := newMeshPair(t)
	mustOpen(t, pair.responder, mustSeal(t, pair.initiator, "one"), "one")
	for _, side := range []**Session{&pair.initiator, &pair.responder} {
		encoded, err := (*side).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := UnmarshalSession(encoded)
		if err != nil {
			t.Fatal(err)
		}
		*side = restored
	}
	mustOpen(t, pair.initiator, mustSeal(t, pair.responder, "two"), "two")
	mustOpen(t, pair.responder, mustSeal(t, pair.initiator, "three"), "three")
}

func TestKeyMeshHidesPacketTypeAndLimitsSize(t *testing.T) {
	pair := newMeshPair(t)
	chaff, err := pair.initiator.Seal(ChaffPacket, []byte("noise"))
	if err != nil {
		t.Fatal(err)
	}
	message := mustSeal(t, pair.initiator, "hello")
	if len(chaff) != len(message) || !bytes.HasPrefix(chaff, []byte(MeshEnvelopePrefix)) {
		t.Fatal("chaff and messages are distinguishable by size or prefix")
	}
	packetType, _, err := pair.responder.Open(chaff)
	if err != nil || packetType != ChaffPacket {
		t.Fatalf("chaff opened as %s, %v", packetType, err)
	}
	if _, err := pair.initiator.Seal(MessagePacket, make([]byte, MaxMeshPayloadSize)); err != nil {
		t.Fatalf("maximum payload rejected: %v", err)
	}
	if _, err := pair.initiator.Seal(MessagePacket, make([]byte, MaxMeshPayloadSize+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversized payload = %v, want ErrMessageTooLarge", err)
	}
}

// The session itself is not concurrency-safe; this verifies the intended use
// (one mutex per conversation) is race-free and loses no message.
func TestKeyMeshConcurrentUseUnderOneLock(t *testing.T) {
	pair := newMeshPair(t)
	mustOpen(t, pair.responder, mustSeal(t, pair.initiator, "start"), "start")
	var mu sync.Mutex
	var wg sync.WaitGroup
	envelopes := make(chan []byte, 64)
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 4; i++ {
				mu.Lock()
				envelope, err := pair.initiator.Seal(MessagePacket, []byte("x"))
				mu.Unlock()
				if err != nil {
					t.Error(err)
					return
				}
				envelopes <- envelope
			}
		}()
	}
	wg.Wait()
	close(envelopes)
	opened := 0
	for envelope := range envelopes {
		if _, _, err := pair.responder.Open(envelope); err != nil {
			t.Fatalf("open concurrent envelope: %v", err)
		}
		opened++
	}
	if opened != 32 {
		t.Fatalf("opened %d envelopes, want 32", opened)
	}
}

// Cwtch re-sends unacknowledged messages after a reconnect. Duplicates from
// the current or an earlier epoch must be recognised as replays (no KEM work,
// no state change), never as tampering.
func TestKeyMeshRecognisesRedeliveredEnvelopes(t *testing.T) {
	pair := newMeshPair(t)
	first := mustSeal(t, pair.initiator, "epoch one")
	mustOpen(t, pair.responder, first, "epoch one")
	mustOpen(t, pair.initiator, mustSeal(t, pair.responder, "reply"), "reply")
	second := mustSeal(t, pair.initiator, "epoch two")
	mustOpen(t, pair.responder, second, "epoch two")

	before, _ := pair.responder.Marshal()
	for _, duplicate := range [][]byte{first, second} {
		if _, _, err := pair.responder.Open(duplicate); !errors.Is(err, ErrMeshReplay) {
			t.Fatalf("re-delivered envelope = %v, want ErrMeshReplay", err)
		}
	}
	after, _ := pair.responder.Marshal()
	if !bytes.Equal(before, after) {
		t.Fatal("a replay changed the session")
	}
	mustOpen(t, pair.responder, mustSeal(t, pair.initiator, "still fine"), "still fine")
}
