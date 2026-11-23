package moireproto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	privateTag = "MPID\x01"

	// PrivateKeyAttribute stores a profile's hybrid identity private key
	// (Cwtch local, SQLCipher-encrypted profile attribute).
	PrivateKeyAttribute = "moireproto_private_v1"
	// PlaintextAttribute stores the decrypted text of a message for display
	// (Cwtch message attribute, SQLCipher-encrypted at rest).
	PlaintextAttribute = "moireproto_plaintext_v1"

	// hybridPublicKeySize is the binary size of a PublicKey: X25519 || ML-KEM-768.
	hybridPublicKeySize = 32 + mlkem.EncapsulationKeySize768
)

// PacketType is the kind of payload carried by a Key Mesh envelope. It is
// encrypted, so chaff and messages are indistinguishable on the wire.
type PacketType string

const (
	MessagePacket PacketType = "msg"
	ChaffPacket   PacketType = "chaff"
)

var (
	ErrInvalidEnvelope = errors.New("invalid MOIRÉ envelope")
	ErrMessageTooLarge = errors.New("message does not fit in one MOIRÉ envelope")
)

// PublicKey is a hybrid ML-KEM-768 + X25519 public key.
type PublicKey struct {
	MLKEM  []byte `json:"mlkem"`
	X25519 []byte `json:"x25519"`
}

// Identity is a hybrid ML-KEM-768 + X25519 key pair. Sub-profiles use one as
// their long-term handshake key; the Key Mesh uses fresh ones as ratchet keys.
type Identity struct {
	kemPrivate *mlkem.DecapsulationKey768
	xPrivate   *ecdh.PrivateKey
}

func GenerateIdentity() (*Identity, error) {
	kemPrivate, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generate ML-KEM-768 key: %w", err)
	}
	xPrivate, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 key: %w", err)
	}
	return &Identity{kemPrivate: kemPrivate, xPrivate: xPrivate}, nil
}

func IdentityFromPrivateBytes(private []byte) (*Identity, error) {
	const privateSize = len(privateTag) + 64 + 32
	if len(private) != privateSize || !bytes.Equal(private[:len(privateTag)], []byte(privateTag)) {
		return nil, fmt.Errorf("%w: invalid private key encoding", ErrInvalidEnvelope)
	}
	kemStart := len(privateTag)
	kemPrivate, err := mlkem.NewDecapsulationKey768(private[kemStart : kemStart+64])
	if err != nil {
		return nil, fmt.Errorf("decode ML-KEM-768 private key: %w", err)
	}
	xPrivate, err := ecdh.X25519().NewPrivateKey(private[kemStart+64:])
	if err != nil {
		return nil, fmt.Errorf("decode X25519 private key: %w", err)
	}
	return &Identity{kemPrivate: kemPrivate, xPrivate: xPrivate}, nil
}

// PrivateBytes returns tag || ML-KEM-768 seed (64) || X25519 scalar (32). The
// caller must wipe the result.
func (identity *Identity) PrivateBytes() ([]byte, error) {
	if identity == nil || identity.kemPrivate == nil || identity.xPrivate == nil {
		return nil, fmt.Errorf("%w: identity is unavailable", ErrInvalidEnvelope)
	}
	private := make([]byte, 0, len(privateTag)+96)
	private = append(private, privateTag...)
	private = append(private, identity.kemPrivate.Bytes()...)
	private = append(private, identity.xPrivate.Bytes()...)
	return private, nil
}

// Destroy drops the private keys. crypto/mlkem and crypto/ecdh keep key
// material in opaque objects that cannot be overwritten from outside, so this
// releases the only references for the garbage collector (best effort; see
// the threat model).
func (identity *Identity) Destroy() {
	if identity == nil {
		return
	}
	identity.kemPrivate = nil
	identity.xPrivate = nil
}

func (identity *Identity) PublicKey() (PublicKey, error) {
	if identity == nil || identity.kemPrivate == nil || identity.xPrivate == nil {
		return PublicKey{}, fmt.Errorf("%w: identity is unavailable", ErrInvalidEnvelope)
	}
	return PublicKey{
		MLKEM:  append([]byte(nil), identity.kemPrivate.EncapsulationKey().Bytes()...),
		X25519: append([]byte(nil), identity.xPrivate.PublicKey().Bytes()...),
	}, nil
}

func (key PublicKey) Validate() error {
	if _, err := mlkem.NewEncapsulationKey768(key.MLKEM); err != nil {
		return fmt.Errorf("invalid ML-KEM-768 public key: %w", err)
	}
	if _, err := ecdh.X25519().NewPublicKey(key.X25519); err != nil {
		return fmt.Errorf("invalid X25519 public key: %w", err)
	}
	return nil
}

// Marshal returns the canonical JSON encoding used for safety numbers.
func (key PublicKey) Marshal() ([]byte, error) {
	if err := key.Validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("encode MOIRÉ public key: %w", err)
	}
	return encoded, nil
}

// Binary returns the fixed-size binary encoding X25519 (32) || ML-KEM-768
// encapsulation key (1184).
func (key PublicKey) Binary() ([]byte, error) {
	if err := key.Validate(); err != nil {
		return nil, err
	}
	encoded := make([]byte, 0, hybridPublicKeySize)
	encoded = append(encoded, key.X25519...)
	encoded = append(encoded, key.MLKEM...)
	return encoded, nil
}

// PublicKeyFromBinary parses the encoding produced by PublicKey.Binary.
func PublicKeyFromBinary(encoded []byte) (PublicKey, error) {
	if len(encoded) != hybridPublicKeySize {
		return PublicKey{}, fmt.Errorf("%w: hybrid public key must be %d bytes", ErrInvalidEnvelope, hybridPublicKeySize)
	}
	key := PublicKey{
		X25519: append([]byte(nil), encoded[:32]...),
		MLKEM:  append([]byte(nil), encoded[32:]...),
	}
	if err := key.Validate(); err != nil {
		return PublicKey{}, err
	}
	return key, nil
}
