package moireproto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

func TestHybridMessageRoundTripUsesFixedEnvelope(t *testing.T) {
	recipient, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := recipient.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("hybrid encrypted message")

	envelope, err := SealMessage(publicKey, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if len(envelope) != EnvelopeSize {
		t.Fatalf("envelope size = %d, want %d", len(envelope), EnvelopeSize)
	}

	packetType, opened, err := Open(recipient, envelope)
	if err != nil {
		t.Fatal(err)
	}
	if packetType != MessagePacket {
		t.Fatalf("packet type = %q, want %q", packetType, MessagePacket)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("opened payload = %q, want %q", opened, plaintext)
	}
}

func TestChaffEnvelopeCanBeAuthenticatedAndIdentified(t *testing.T) {
	recipient, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := recipient.PublicKey()
	if err != nil {
		t.Fatal(err)
	}

	envelope, err := SealChaff(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(envelope) != EnvelopeSize {
		t.Fatalf("envelope size = %d, want %d", len(envelope), EnvelopeSize)
	}
	packetType, payload, err := Open(recipient, envelope)
	if err != nil {
		t.Fatal(err)
	}
	if packetType != ChaffPacket || len(payload) == 0 {
		t.Fatalf("opened chaff = (%q, %d bytes), want non-empty chaff", packetType, len(payload))
	}
}

func TestOpenRejectsTamperingWrongIdentityAndInvalidLength(t *testing.T) {
	recipient, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := recipient.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := SealMessage(publicKey, []byte("authenticated"))
	if err != nil {
		t.Fatal(err)
	}

	packet, err := parseEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.DecodeString(packet.Payload)
	if err != nil {
		t.Fatal(err)
	}
	payload[len(payload)-1] ^= 1
	packet.Payload = base64.StdEncoding.EncodeToString(payload)
	packet.Padding = ""
	tampered, err := marshalPadded(packet)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(recipient, tampered); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("tampered envelope error = %v, want ErrInvalidEnvelope", err)
	}

	wrongIdentity, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(wrongIdentity, envelope); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("wrong identity error = %v, want ErrInvalidEnvelope", err)
	}
	if _, _, err := Open(recipient, envelope[:len(envelope)-1]); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("short envelope error = %v, want ErrInvalidEnvelope", err)
	}
}

func TestIdentityAndPublicKeySerialization(t *testing.T) {
	identity, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	privateBytes, err := identity.PrivateBytes()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateBytes)
	restored, err := IdentityFromPrivateBytes(privateBytes)
	if err != nil {
		t.Fatal(err)
	}

	publicKey, err := identity.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey, err := publicKey.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	restoredPublicKey, err := ParsePublicKey(encodedPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	message, err := SealMessage(restoredPublicKey, []byte("serialization"))
	if err != nil {
		t.Fatal(err)
	}
	packetType, opened, err := Open(restored, message)
	if err != nil {
		t.Fatal(err)
	}
	if packetType != MessagePacket || string(opened) != "serialization" {
		t.Fatalf("restored key opened (%q, %q), want message and plaintext", packetType, opened)
	}
}

func TestSealRejectsMessagesThatDoNotFit(t *testing.T) {
	identity, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := identity.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	_, err = SealMessage(publicKey, bytes.Repeat([]byte("x"), EnvelopeSize))
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversized message error = %v, want ErrMessageTooLarge", err)
	}
}
