package moireproto

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"testing"
)

// peekHeader decrypts an envelope's header with receiver's header keys,
// without changing receiver.
func peekHeader(t *testing.T, receiver *Session, envelope []byte) meshHeader {
	t.Helper()
	raw, err := decodeMeshEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	header, _, err := receiver.openHeader(raw[:meshHeaderSize])
	if err != nil {
		t.Fatalf("open header: %v", err)
	}
	return header
}

func roundTripMarshal(t *testing.T, session *Session) *Session {
	t.Helper()
	encoded, err := session.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UnmarshalSession(encoded)
	if err != nil {
		t.Fatal(err)
	}
	session.Destroy()
	return restored
}

// Header keys rotate with every asymmetric step, in both directions, and
// survive persistence at every point of a long conversation.
func TestHeaderKeysRotateAcrossManyRatchetRounds(t *testing.T) {
	pair := newMeshPair(t)
	sendKeys := map[string]bool{}
	for round := 0; round < 12; round++ {
		sender, receiver := &pair.initiator, &pair.responder
		if round%2 == 1 {
			sender, receiver = receiver, sender
		}
		for i := 0; i < 1+round%3; i++ {
			body := fmt.Sprintf("round %d message %d", round, i)
			mustOpen(t, *receiver, mustSeal(t, *sender, body), body)
		}
		key := string((*sender).headerSend)
		if sendKeys[key] {
			t.Fatalf("round %d reused a header key", round)
		}
		sendKeys[key] = true
		if bytes.Equal((*sender).headerSend, (*sender).nextHeaderSend) {
			t.Fatal("HeaderKey equals NextHeaderKey")
		}
		if !bytes.Equal((*sender).headerSend, (*receiver).headerRecv) ||
			!bytes.Equal((*sender).nextHeaderSend, (*receiver).nextHeaderRecv) {
			t.Fatalf("round %d: header keys of the two directions disagree", round)
		}
		pair.initiator = roundTripMarshal(t, pair.initiator)
		pair.responder = roundTripMarshal(t, pair.responder)
	}
	if len(pair.responder.past) == 0 || len(pair.responder.past) > maxPastEpochs {
		t.Fatalf("past receive epochs = %d", len(pair.responder.past))
	}
}

// Envelopes from several epochs, delivered in a shuffled order: each one
// opens exactly once, whether it arrives before or after the epoch change.
func TestHeaderEncryptionOutOfOrderAcrossEpochs(t *testing.T) {
	pair := newMeshPair(t)
	type pending struct {
		envelope []byte
		body     string
	}
	var late []pending
	for epoch := 0; epoch < 4; epoch++ {
		var batch []pending
		for i := 0; i < 5; i++ {
			body := fmt.Sprintf("epoch %d #%d", epoch, i)
			batch = append(batch, pending{mustSeal(t, pair.initiator, body), body})
		}
		// The last one arrives first; the others are held back.
		last := batch[len(batch)-1]
		mustOpen(t, pair.responder, last.envelope, last.body)
		late = append(late, batch[:len(batch)-1]...)
		reply := fmt.Sprintf("reply %d", epoch)
		mustOpen(t, pair.initiator, mustSeal(t, pair.responder, reply), reply)
	}
	random := mathrand.New(mathrand.NewPCG(1, 2))
	random.Shuffle(len(late), func(i, j int) { late[i], late[j] = late[j], late[i] })
	for _, message := range late {
		mustOpen(t, pair.responder, message.envelope, message.body)
	}
	for _, message := range late {
		if _, _, err := pair.responder.Open(message.envelope); !errors.Is(err, ErrMeshReplay) {
			t.Fatalf("second delivery of %q = %v, want ErrMeshReplay", message.body, err)
		}
	}
	mustOpen(t, pair.responder, mustSeal(t, pair.initiator, "after"), "after")
}

// None of the plaintext header fields (version byte, hybrid ratchet public
// key, ML-KEM ciphertext, N, PN) appears anywhere in the 6144-byte envelope.
func TestEnvelopeCarriesNoPlaintextHeaderField(t *testing.T) {
	pair := newMeshPair(t)
	mustOpen(t, pair.responder, mustSeal(t, pair.initiator, "a"), "a")
	mustOpen(t, pair.initiator, mustSeal(t, pair.responder, "b"), "b")
	for i := 0; i < 3; i++ {
		envelope := mustSeal(t, pair.initiator, "payload")
		raw, err := base64.StdEncoding.DecodeString(string(envelope))
		if err != nil || len(raw) != meshBinarySize {
			t.Fatalf("envelope is not %d bytes of base64", meshBinarySize)
		}
		header := peekHeader(t, pair.responder, envelope)
		counters := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, header.prevN), header.n)
		for name, field := range map[string][]byte{
			"X25519 ratchet key":   header.pub[:32],
			"ML-KEM ratchet key":   header.pub[32:96],
			"ML-KEM ciphertext":    header.ct[:64],
			"own ratchet key":      pair.initiator.selfPub[:32],
			"version and key":      append([]byte{meshVersion}, header.pub[:16]...),
			"counters and context": append(header.ct[len(header.ct)-8:], counters...),
		} {
			if bytes.Contains(raw, field) {
				t.Fatalf("envelope %d contains the plaintext %s", i, name)
			}
			if bytes.Contains(envelope, []byte(base64.StdEncoding.EncodeToString(field)[:16])) {
				t.Fatalf("envelope %d contains the base64 of the %s", i, name)
			}
		}
		if bytes.HasPrefix(envelope, []byte("MOIRE")) {
			t.Fatal("envelope still carries a plaintext prefix")
		}
		mustOpen(t, pair.responder, envelope, "payload")
	}
}

// Any bit flipped in the encrypted header (nonce, sealed header, tag) is
// rejected as invalid, never as a replay, and leaves the session untouched.
// So is a header sealed under a key the receiver does not hold.
func TestTamperedOrForgedHeaderIsRejected(t *testing.T) {
	pair := newMeshPair(t)
	envelope := mustSeal(t, pair.initiator, "intact")
	raw, _ := decodeMeshEnvelope(envelope)
	before, _ := pair.responder.Marshal()

	for _, offset := range []int{0, meshNonceSize - 1, meshNonceSize, meshNonceSize + 1, meshHeaderSize / 2, meshHeaderSize - 1} {
		tampered := append([]byte(nil), raw...)
		tampered[offset] ^= 0x80
		encoded := []byte(base64.StdEncoding.EncodeToString(tampered))
		_, _, err := pair.responder.Open(encoded)
		if err == nil || errors.Is(err, ErrMeshReplay) || !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("header byte %d flipped: err = %v, want ErrInvalidEnvelope", offset, err)
		}
	}
	// A structurally valid header sealed under a foreign header key.
	other := newMeshPair(t)
	foreign := mustSeal(t, other.initiator, "foreign")
	if _, _, err := pair.responder.Open(foreign); err == nil || errors.Is(err, ErrMeshReplay) {
		t.Fatalf("foreign envelope: err = %v", err)
	}
	// The genuine header with a swapped body still fails (header is AAD).
	spliced := append(append([]byte(nil), raw[:meshHeaderSize]...), mustDecode(t, foreign)[meshHeaderSize:]...)
	if _, _, err := pair.responder.Open([]byte(base64.StdEncoding.EncodeToString(spliced))); err == nil {
		t.Fatal("genuine header with a foreign body was accepted")
	}
	after, _ := pair.responder.Marshal()
	if !bytes.Equal(before, after) {
		t.Fatal("a rejected header changed the session state")
	}
	mustOpen(t, pair.responder, envelope, "intact")
}

func mustDecode(t *testing.T, envelope []byte) []byte {
	t.Helper()
	raw, err := decodeMeshEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Envelope shape checks: base64 alphabet only, exact length.
func TestLooksLikeMeshEnvelopeShape(t *testing.T) {
	pair := newMeshPair(t)
	envelope := mustSeal(t, pair.initiator, "x")
	if !LooksLikeMeshEnvelope(envelope) {
		t.Fatal("genuine envelope rejected")
	}
	for name, candidate := range map[string][]byte{
		"short":    envelope[:len(envelope)-4],
		"long":     append(append([]byte(nil), envelope...), 'A', 'A', 'A', 'A'),
		"padding":  append(append([]byte(nil), envelope[:len(envelope)-1]...), '='),
		"newline":  append(append([]byte(nil), envelope[:len(envelope)-1]...), '\n'),
		"url-safe": append(append([]byte(nil), envelope[:len(envelope)-1]...), '-'),
	} {
		if LooksLikeMeshEnvelope(candidate) {
			t.Fatalf("%s candidate accepted", name)
		}
	}
}

// A session stored by MOIRÉ 3.x (plaintext headers) is refused with a clear
// error instead of being misread.
func TestLegacySessionRecordIsRefused(t *testing.T) {
	legacy, _ := json.Marshal(map[string]any{"v": 1, "rk": make([]byte, 32)})
	if _, err := UnmarshalSession(legacy); !errors.Is(err, ErrLegacySession) {
		t.Fatalf("legacy record = %v, want ErrLegacySession", err)
	}
	pair := newMeshPair(t)
	encoded, _ := pair.initiator.Marshal()
	var record map[string]any
	_ = json.Unmarshal(encoded, &record)
	delete(record, "nhks")
	broken, _ := json.Marshal(record)
	if _, err := UnmarshalSession(broken); err == nil {
		t.Fatal("record without a next header key was accepted")
	}
}

// Destroy wipes the header keys and past epochs as well.
func TestDestroyWipesHeaderKeys(t *testing.T) {
	pair := newMeshPair(t)
	mustOpen(t, pair.responder, mustSeal(t, pair.initiator, "a"), "a")
	mustOpen(t, pair.initiator, mustSeal(t, pair.responder, "b"), "b")
	mustOpen(t, pair.responder, mustSeal(t, pair.initiator, "c"), "c")
	keys := [][]byte{pair.responder.headerRecv, pair.responder.nextHeaderRecv, pair.responder.nextHeaderSend}
	if len(pair.responder.past) == 0 {
		t.Fatal("expected a past epoch")
	}
	keys = append(keys, pair.responder.past[0].HeaderKey)
	pair.responder.Destroy()
	for index, key := range keys {
		if !bytes.Equal(key, make([]byte, len(key))) {
			t.Fatalf("key %d was not wiped", index)
		}
	}
}
