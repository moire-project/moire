package moireproto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	EnvelopeSize = 2048
	protocolTag  = "moireproto/v1"
	privateTag   = "MPID\x01"

	PublicKeyAttribute  = "moireproto_public_v1"
	PrivateKeyAttribute = "moireproto_private_v1"
	PlaintextAttribute  = "moireproto_plaintext_v1"
)

type PacketType string

const (
	MessagePacket PacketType = "msg"
	ChaffPacket   PacketType = "chaff"
)

var (
	ErrInvalidEnvelope = errors.New("invalid MOIRÉ envelope")
	ErrMessageTooLarge = errors.New("message does not fit in a 2048-byte envelope")
)

type PublicKey struct {
	MLKEM  []byte `json:"mlkem"`
	X25519 []byte `json:"x25519"`
}

type Identity struct {
	kemPrivate *mlkem.DecapsulationKey768
	xPrivate   *ecdh.PrivateKey
}

type envelope struct {
	Type    PacketType `json:"type"`
	Payload string     `json:"payload"`
	Padding string     `json:"padding"`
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

func ParsePublicKey(encoded []byte) (PublicKey, error) {
	var key PublicKey
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&key); err != nil {
		return PublicKey{}, fmt.Errorf("decode MOIRÉ public key: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return PublicKey{}, fmt.Errorf("decode MOIRÉ public key: trailing data")
	}
	canonical, err := json.Marshal(key)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return PublicKey{}, fmt.Errorf("decode MOIRÉ public key: non-canonical encoding")
	}
	if err := key.Validate(); err != nil {
		return PublicKey{}, err
	}
	return key, nil
}

func SealMessage(recipient PublicKey, plaintext []byte) ([]byte, error) {
	return seal(recipient, MessagePacket, plaintext)
}

func SealChaff(recipient PublicKey) ([]byte, error) {
	payload := make([]byte, 32)
	if _, err := rand.Read(payload); err != nil {
		return nil, fmt.Errorf("generate chaff payload: %w", err)
	}
	defer clear(payload)
	return seal(recipient, ChaffPacket, payload)
}

func Open(identity *Identity, encoded []byte) (PacketType, []byte, error) {
	if identity == nil || identity.kemPrivate == nil || identity.xPrivate == nil {
		return "", nil, fmt.Errorf("%w: identity is unavailable", ErrInvalidEnvelope)
	}
	packet, err := parseEnvelope(encoded)
	if err != nil {
		return "", nil, err
	}
	payload, err := base64.StdEncoding.DecodeString(packet.Payload)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid payload encoding", ErrInvalidEnvelope)
	}
	if base64.StdEncoding.EncodeToString(payload) != packet.Payload {
		return "", nil, fmt.Errorf("%w: non-canonical payload encoding", ErrInvalidEnvelope)
	}

	const ephemeralKeySize = 32
	if len(payload) < 2 {
		return "", nil, fmt.Errorf("%w: truncated encrypted payload", ErrInvalidEnvelope)
	}
	kemCiphertextSize := int(binary.BigEndian.Uint16(payload[:2]))
	if kemCiphertextSize != mlkem.CiphertextSize768 {
		return "", nil, fmt.Errorf("%w: invalid ML-KEM ciphertext size", ErrInvalidEnvelope)
	}
	const keyOffset = 2
	const ephemeralKeyOffset = keyOffset
	const kemCiphertextOffset = ephemeralKeyOffset + ephemeralKeySize
	headerSize := kemCiphertextOffset + kemCiphertextSize
	nonceSize := 12
	if len(payload) < headerSize+nonceSize+16 {
		return "", nil, fmt.Errorf("%w: truncated encrypted payload", ErrInvalidEnvelope)
	}
	ephemeralKey, err := ecdh.X25519().NewPublicKey(payload[ephemeralKeyOffset:kemCiphertextOffset])
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid X25519 encapsulation", ErrInvalidEnvelope)
	}
	kemCiphertext := payload[kemCiphertextOffset:headerSize]
	nonce := payload[headerSize : headerSize+nonceSize]
	ciphertext := payload[headerSize+nonceSize:]

	kemSecret, err := identity.kemPrivate.Decapsulate(kemCiphertext)
	if err != nil {
		return "", nil, fmt.Errorf("%w: ML-KEM decapsulation failed", ErrInvalidEnvelope)
	}
	xSecret, err := identity.xPrivate.ECDH(ephemeralKey)
	if err != nil {
		return "", nil, fmt.Errorf("%w: X25519 agreement failed", ErrInvalidEnvelope)
	}
	key, err := deriveKey(kemSecret, xSecret, packet.Type)
	clear(kemSecret)
	clear(xSecret)
	if err != nil {
		return "", nil, err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", nil, fmt.Errorf("create AES-256 cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", nil, fmt.Errorf("create AES-GCM: %w", err)
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(protocolTag+"/"+string(packet.Type)))
	if err != nil {
		return "", nil, fmt.Errorf("%w: AES-GCM authentication failed", ErrInvalidEnvelope)
	}
	return packet.Type, plaintext, nil
}

func LooksLikeEnvelope(encoded []byte) bool {
	if len(encoded) != EnvelopeSize {
		return false
	}
	return bytes.HasPrefix(encoded, []byte(`{"type":"msg","payload":`)) ||
		bytes.HasPrefix(encoded, []byte(`{"type":"chaff","payload":`))
}

func seal(recipient PublicKey, packetType PacketType, plaintext []byte) ([]byte, error) {
	if packetType != MessagePacket && packetType != ChaffPacket {
		return nil, fmt.Errorf("%w: unsupported packet type", ErrInvalidEnvelope)
	}
	encapsulationKey, err := mlkem.NewEncapsulationKey768(recipient.MLKEM)
	if err != nil {
		return nil, fmt.Errorf("invalid recipient ML-KEM-768 key: %w", err)
	}
	recipientXKey, err := ecdh.X25519().NewPublicKey(recipient.X25519)
	if err != nil {
		return nil, fmt.Errorf("invalid recipient X25519 key: %w", err)
	}

	kemSecret, kemCiphertext := encapsulationKey.Encapsulate()
	defer clear(kemSecret)
	ephemeralKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral X25519 key: %w", err)
	}
	xSecret, err := ephemeralKey.ECDH(recipientXKey)
	if err != nil {
		return nil, fmt.Errorf("derive ephemeral X25519 secret: %w", err)
	}
	defer clear(xSecret)

	key, err := deriveKey(kemSecret, xSecret, packetType)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES-256 cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create AES-GCM: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate AES-GCM nonce: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, []byte(protocolTag+"/"+string(packetType)))

	payload := make([]byte, 0, 2+len(ephemeralKey.PublicKey().Bytes())+len(kemCiphertext)+len(nonce)+len(ciphertext))
	payload = binary.BigEndian.AppendUint16(payload, uint16(len(kemCiphertext)))
	payload = append(payload, ephemeralKey.PublicKey().Bytes()...)
	payload = append(payload, kemCiphertext...)
	payload = append(payload, nonce...)
	payload = append(payload, ciphertext...)
	defer clear(payload)

	packet := envelope{
		Type:    packetType,
		Payload: base64.StdEncoding.EncodeToString(payload),
	}
	encoded, err := marshalPadded(packet)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func deriveKey(kemSecret, xSecret []byte, packetType PacketType) ([]byte, error) {
	combined := make([]byte, 0, len(kemSecret)+len(xSecret))
	combined = append(combined, kemSecret...)
	combined = append(combined, xSecret...)
	key, err := hkdf.Key(sha256.New, combined, nil, protocolTag+"/"+string(packetType), 32)
	clear(combined)
	if err != nil {
		return nil, fmt.Errorf("derive hybrid encryption key: %w", err)
	}
	return key, nil
}

func marshalPadded(packet envelope) ([]byte, error) {
	encoded, err := json.Marshal(packet)
	if err != nil {
		return nil, fmt.Errorf("encode MOIRÉ envelope: %w", err)
	}
	paddingSize := EnvelopeSize - len(encoded)
	if paddingSize < 0 {
		return nil, ErrMessageTooLarge
	}
	padding := make([]byte, paddingSize)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
	random := make([]byte, paddingSize)
	if _, err := rand.Read(random); err != nil {
		return nil, fmt.Errorf("generate envelope padding: %w", err)
	}
	for index, value := range random {
		padding[index] = alphabet[value&31]
	}
	clear(random)
	packet.Padding = string(padding)
	clear(padding)
	encoded, err = json.Marshal(packet)
	if err != nil {
		return nil, fmt.Errorf("encode padded MOIRÉ envelope: %w", err)
	}
	if len(encoded) != EnvelopeSize {
		return nil, fmt.Errorf("encode MOIRÉ envelope: got %d bytes, want %d", len(encoded), EnvelopeSize)
	}
	return encoded, nil
}

func parseEnvelope(encoded []byte) (envelope, error) {
	if len(encoded) != EnvelopeSize {
		return envelope{}, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidEnvelope, len(encoded), EnvelopeSize)
	}
	var packet envelope
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&packet); err != nil {
		return envelope{}, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return envelope{}, fmt.Errorf("%w: trailing data", ErrInvalidEnvelope)
	}
	if (packet.Type != MessagePacket && packet.Type != ChaffPacket) || packet.Payload == "" {
		return envelope{}, fmt.Errorf("%w: unsupported type or empty payload", ErrInvalidEnvelope)
	}
	canonical, err := json.Marshal(packet)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return envelope{}, fmt.Errorf("%w: non-canonical encoding", ErrInvalidEnvelope)
	}
	return packet, nil
}

// hybridPublicKeySize is the binary size of a PublicKey: X25519 || ML-KEM-768.
const hybridPublicKeySize = 32 + mlkem.EncapsulationKeySize768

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
