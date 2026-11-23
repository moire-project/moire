package moireproto

import (
	"bytes"
	"testing"
)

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
	original, _ := identity.PublicKey()
	again, _ := restored.PublicKey()
	a, err := original.Binary()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := again.Binary()
	if !bytes.Equal(a, b) || len(a) != hybridPublicKeySize {
		t.Fatal("restored identity has a different public key")
	}
	parsed, err := PublicKeyFromBinary(a)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := parsed.Binary(); !bytes.Equal(a, c) {
		t.Fatal("binary public key round trip changed the key")
	}

	// A restored identity still completes a Key Mesh exchange.
	responderKey, _ := restored.PublicKey()
	initiatorIdentity, _ := GenerateIdentity()
	initiatorKey, _ := initiatorIdentity.PublicKey()
	token := bytes.Repeat([]byte{7}, InvitationTokenSize)
	secret, err := BootstrapSecret(token, "a", "b", initiatorKey, responderKey)
	if err != nil {
		t.Fatal(err)
	}
	initiator, _ := NewInitiatorSession(secret, initiatorIdentity, responderKey)
	responder, _ := NewResponderSession(secret, restored)
	envelope, err := initiator.Seal(MessagePacket, []byte("serialization"))
	if err != nil {
		t.Fatal(err)
	}
	if _, body, err := responder.Open(envelope); err != nil || string(body) != "serialization" {
		t.Fatalf("restored identity could not open: %q, %v", body, err)
	}
}

func TestInvalidKeyEncodingsAreRejected(t *testing.T) {
	for _, private := range [][]byte{nil, []byte("MPID\x01short"), bytes.Repeat([]byte{1}, len(privateTag)+96)} {
		if _, err := IdentityFromPrivateBytes(private); err == nil {
			t.Fatalf("invalid private key %x was accepted", private)
		}
	}
	for _, public := range [][]byte{nil, make([]byte, hybridPublicKeySize-1), make([]byte, hybridPublicKeySize+1)} {
		if _, err := PublicKeyFromBinary(public); err == nil {
			t.Fatalf("invalid public key of %d bytes was accepted", len(public))
		}
	}
	// A low-order (all-zero) X25519 ratchet key parses, but no session can
	// be built on it: the agreement is rejected.
	weak, err := PublicKeyFromBinary(make([]byte, hybridPublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	self, _ := GenerateIdentity()
	session, err := NewInitiatorSession(bytes.Repeat([]byte{1}, 32), self, weak)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Seal(MessagePacket, []byte("x")); err == nil {
		t.Fatal("a session was established with a low-order X25519 key")
	}
	var empty *Identity
	if _, err := empty.PublicKey(); err == nil {
		t.Fatal("nil identity returned a public key")
	}
}
