package moireproto

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// InvitationTokenSize is the size of the one-time secret in an invitation.
const InvitationTokenSize = 32

const (
	invitationPrefix = "moire-invite-v1:"
	helloPrefix      = "MOIRE-HELLO/1:"
	helloAckPrefix   = "MOIRE-HELLO-ACK/1:"
	onionAddressSize = 56
)

var ErrInvalidInvitation = errors.New("invalid MOIRÉ invitation")

// Invitation is a one-time contact code: the onion address of a sub-profile
// created only for this contact, plus a random token that the invitee must
// present in its first message. The inviter accepts exactly one peer per
// invitation.
type Invitation struct {
	Address string
	Token   []byte
}

// NewInvitation creates an invitation for the given v3 onion address
// (without the ".onion" suffix).
func NewInvitation(address string) (Invitation, error) {
	if !validOnionAddress(address) {
		return Invitation{}, fmt.Errorf("%w: invalid onion address", ErrInvalidInvitation)
	}
	token := make([]byte, InvitationTokenSize)
	if _, err := rand.Read(token); err != nil {
		return Invitation{}, fmt.Errorf("generate invitation token: %w", err)
	}
	return Invitation{Address: address, Token: token}, nil
}

// Encode returns the text form: moire-invite-v1:<onion>.<base64url token>.
func (invitation Invitation) Encode() string {
	return invitationPrefix + invitation.Address + "." +
		base64.RawURLEncoding.EncodeToString(invitation.Token)
}

// ParseInvitation parses and validates the text form produced by Encode.
func ParseInvitation(code string) (Invitation, error) {
	code = strings.TrimSpace(code)
	rest, ok := strings.CutPrefix(code, invitationPrefix)
	if !ok {
		return Invitation{}, fmt.Errorf("%w: unknown format", ErrInvalidInvitation)
	}
	address, encodedToken, ok := strings.Cut(rest, ".")
	if !ok || !validOnionAddress(address) {
		return Invitation{}, fmt.Errorf("%w: invalid onion address", ErrInvalidInvitation)
	}
	token, err := base64.RawURLEncoding.DecodeString(encodedToken)
	if err != nil || len(token) != InvitationTokenSize ||
		base64.RawURLEncoding.EncodeToString(token) != encodedToken {
		return Invitation{}, fmt.Errorf("%w: invalid token", ErrInvalidInvitation)
	}
	return Invitation{Address: address, Token: token}, nil
}

// TokensEqual compares invitation tokens in constant time.
func TokensEqual(expected, presented []byte) bool {
	return len(expected) == InvitationTokenSize &&
		subtle.ConstantTimeCompare(expected, presented) == 1
}

type helloMessage struct {
	Token string `json:"t,omitempty"`
	Key   string `json:"k"`
}

// EncodeHello is the invitee's first message to the invitation address: the
// one-time token and the invitee's hybrid identity key. It travels inside the
// Cwtch channel, which is end-to-end encrypted and authenticated to both
// onion addresses.
func EncodeHello(token []byte, key PublicKey) (string, error) {
	if len(token) != InvitationTokenSize {
		return "", fmt.Errorf("%w: invalid token", ErrInvalidInvitation)
	}
	return encodeHandshake(helloPrefix, token, key)
}

// ParseHello returns ok=false when body is not a hello message at all.
func ParseHello(body string) (token []byte, key PublicKey, ok bool, err error) {
	message, ok, err := parseHandshake(helloPrefix, body)
	if !ok || err != nil {
		return nil, PublicKey{}, ok, err
	}
	token, err = base64.RawURLEncoding.DecodeString(message.Token)
	if err != nil || len(token) != InvitationTokenSize {
		return nil, PublicKey{}, true, fmt.Errorf("%w: invalid hello token", ErrInvalidInvitation)
	}
	key, err = decodeHandshakeKey(message.Key)
	return token, key, true, err
}

// EncodeHelloAck is the inviter's reply carrying its hybrid identity key.
func EncodeHelloAck(key PublicKey) (string, error) {
	return encodeHandshake(helloAckPrefix, nil, key)
}

// ParseHelloAck returns ok=false when body is not a hello-ack message.
func ParseHelloAck(body string) (PublicKey, bool, error) {
	message, ok, err := parseHandshake(helloAckPrefix, body)
	if !ok || err != nil {
		return PublicKey{}, ok, err
	}
	if message.Token != "" {
		return PublicKey{}, true, fmt.Errorf("%w: unexpected token in hello-ack", ErrInvalidInvitation)
	}
	key, err := decodeHandshakeKey(message.Key)
	return key, true, err
}

func encodeHandshake(prefix string, token []byte, key PublicKey) (string, error) {
	binaryKey, err := key.Binary()
	if err != nil {
		return "", err
	}
	message := helloMessage{Key: base64.RawURLEncoding.EncodeToString(binaryKey)}
	if token != nil {
		message.Token = base64.RawURLEncoding.EncodeToString(token)
	}
	encoded, err := json.Marshal(message)
	if err != nil {
		return "", err
	}
	return prefix + string(encoded), nil
}

func parseHandshake(prefix, body string) (helloMessage, bool, error) {
	rest, ok := strings.CutPrefix(body, prefix)
	if !ok {
		return helloMessage{}, false, nil
	}
	var message helloMessage
	decoder := json.NewDecoder(strings.NewReader(rest))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&message); err != nil {
		return helloMessage{}, true, fmt.Errorf("%w: %v", ErrInvalidInvitation, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return helloMessage{}, true, fmt.Errorf("%w: trailing handshake data", ErrInvalidInvitation)
	}
	return message, true, nil
}

func decodeHandshakeKey(encoded string) (PublicKey, error) {
	binaryKey, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: invalid handshake key", ErrInvalidInvitation)
	}
	return PublicKeyFromBinary(binaryKey)
}

func validOnionAddress(address string) bool {
	if len(address) != onionAddressSize {
		return false
	}
	return bytes.IndexFunc([]byte(address), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '2' && r <= '7')
	}) == -1
}
