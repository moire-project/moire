package moireproto

import (
	"bytes"
	"strings"
	"testing"
)

func TestInvitationRoundTripAndValidation(t *testing.T) {
	address := strings.Repeat("a", 55) + "d"
	invitation, err := NewInvitation(address)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewInvitation(address)
	if bytes.Equal(invitation.Token, other.Token) {
		t.Fatal("two invitations share a token")
	}
	parsed, err := ParseInvitation("  " + invitation.Encode() + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Address != address || !TokensEqual(invitation.Token, parsed.Token) {
		t.Fatal("parsed invitation differs")
	}
	if TokensEqual(invitation.Token, other.Token) {
		t.Fatal("different tokens compared equal")
	}
	for _, bad := range []string{
		"",
		address,
		"moire-invite-v1:" + address,
		"moire-invite-v1:" + address + ".short",
		"moire-invite-v1:" + strings.Repeat("A", 56) + "." + strings.Repeat("A", 43),
		"moire-invite-v2:" + address + "." + strings.Repeat("A", 43),
		invitation.Encode() + "=",
	} {
		if _, err := ParseInvitation(bad); err == nil {
			t.Fatalf("invalid invitation %q was accepted", bad)
		}
	}
	if _, err := NewInvitation("not-an-onion"); err == nil {
		t.Fatal("invalid onion address was accepted")
	}
}

func TestHelloAndAckRoundTrip(t *testing.T) {
	identity, _ := GenerateIdentity()
	key, _ := identity.PublicKey()
	invitation, _ := NewInvitation(strings.Repeat("c", 56))

	hello, err := EncodeHello(invitation.Token, key)
	if err != nil {
		t.Fatal(err)
	}
	token, parsedKey, ok, err := ParseHello(hello)
	if err != nil || !ok || !TokensEqual(invitation.Token, token) {
		t.Fatalf("ParseHello = ok %v, err %v", ok, err)
	}
	if a, _ := parsedKey.Binary(); !bytes.Equal(a, mustBinary(t, key)) {
		t.Fatal("hello key differs")
	}

	ack, err := EncodeHelloAck(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := ParseHelloAck(ack); err != nil || !ok {
		t.Fatalf("ParseHelloAck = ok %v, err %v", ok, err)
	}
	if _, _, ok, _ := ParseHello(ack); ok {
		t.Fatal("an ack parsed as a hello")
	}
	if _, ok, _ := ParseHelloAck("plain text"); ok {
		t.Fatal("plain text parsed as an ack")
	}
	if _, _, ok, err := ParseHello(hello + "{}"); !ok || err == nil {
		t.Fatal("hello with trailing data was accepted")
	}
	if len(hello) > 4096 {
		t.Fatalf("hello is %d bytes; it must fit one Cwtch packet comfortably", len(hello))
	}
}

func mustBinary(t *testing.T, key PublicKey) []byte {
	t.Helper()
	encoded, err := key.Binary()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
