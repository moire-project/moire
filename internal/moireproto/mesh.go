package moireproto

// MOIRÉ Key Mesh: a double ratchet whose asymmetric step is a hybrid
// ML-KEM-768 + X25519 key agreement and whose every derivation is
// HKDF-SHA256.
//
//   - Symmetric step (every message sent and every message received): the
//     chain key is replaced by HKDF(chain) -> (next chain key, message key).
//     The message key is used for exactly one AES-256-GCM operation and then
//     wiped, and the previous chain key is wiped immediately, so a state
//     captured later cannot decrypt earlier messages (forward secrecy).
//   - Asymmetric step (every change of speaker): the sender generates a fresh
//     hybrid ratchet key pair, encapsulates to the peer's latest ratchet key
//     with ML-KEM-768 and runs X25519 against it, and mixes both secrets into
//     the root key with HKDF. The receiver decapsulates with the matching
//     private key and then discards it. A compromise is healed as soon as both
//     sides have spoken again (post-compromise security).
//
// Wire format: MeshEnvelopePrefix || base64(header || AES-GCM(inner)), always
// exactly MeshEnvelopeSize bytes. The packet type (message, chaff, control)
// is inside the ciphertext, so chaff and messages are indistinguishable.
//
// This construction follows the Signal Double Ratchet with the DH replaced by
// a hybrid KEM. It has unit tests but has NOT been independently audited.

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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

const (
	MeshEnvelopePrefix = "MOIRE/2:"
	MeshEnvelopeSize   = 6144

	meshTag             = "moire-mesh/v1"
	meshVersion    byte = 1
	meshBinarySize      = (MeshEnvelopeSize - len(MeshEnvelopePrefix)) / 4 * 3
	meshHeaderSize      = 1 + hybridPublicKeySize + mlkem.CiphertextSize768 + 4 + 4
	meshGCMTagSize      = 16
	meshInnerSize       = meshBinarySize - meshHeaderSize - meshGCMTagSize

	// MaxMeshPayloadSize is the largest payload one envelope can carry.
	MaxMeshPayloadSize = meshInnerSize - 3

	maxSkippedPerStep = 256
	maxStoredSkipped  = 512
	// maxSeenEpochs bounds the remembered fingerprints of past receive epochs,
	// used to recognise re-delivered old envelopes without any KEM work.
	maxSeenEpochs = 32
)

// ControlPacket carries protocol-internal content (for example the session
// confirmation that lets the responder start sending).
const ControlPacket PacketType = "ctl"

var (
	ErrSessionNotReady = errors.New("MOIRÉ secure session is not established yet")
	ErrMeshReplay      = errors.New("MOIRÉ message was already received or its key was discarded")
)

// Session is one side of a Key Mesh conversation. It is not safe for
// concurrent use; callers serialize access. Seal and Open are transactional:
// on error the session is left unchanged.
type Session struct {
	rootKey   []byte
	self      []byte // current ratchet private key (Identity.PrivateBytes)
	selfPub   []byte // binary public key of self
	remote    []byte // latest ratchet public key received from the peer
	sendChain []byte
	sendCT    []byte // ML-KEM ciphertext that opened the current send epoch
	sendN     uint32
	prevN     uint32
	recvChain []byte
	recvPub   []byte // ratchet public key of the current receive epoch
	recvN     uint32
	skipped   map[string][]byte
	order     []string
	seen      []string // fingerprints of past receive-epoch ratchet keys
}

type meshHeader struct {
	pub   []byte
	ct    []byte
	prevN uint32
	n     uint32
}

// BootstrapSecret derives the initial root key shared by both sides of an
// invitation. It binds the one-time invitation token to both onion addresses
// and both hybrid identity keys.
func BootstrapSecret(
	token []byte,
	initiatorAddress, responderAddress string,
	initiatorKey, responderKey PublicKey,
) ([]byte, error) {
	if len(token) != InvitationTokenSize {
		return nil, fmt.Errorf("invitation token must be %d bytes", InvitationTokenSize)
	}
	initiator, err := initiatorKey.Binary()
	if err != nil {
		return nil, fmt.Errorf("initiator key: %w", err)
	}
	responder, err := responderKey.Binary()
	if err != nil {
		return nil, fmt.Errorf("responder key: %w", err)
	}
	transcript := sha256.New()
	for _, part := range [][]byte{
		[]byte(meshTag + "/bootstrap"),
		[]byte(initiatorAddress),
		[]byte(responderAddress),
		initiator,
		responder,
	} {
		_ = binary.Write(transcript, binary.BigEndian, uint32(len(part)))
		transcript.Write(part)
	}
	secret, err := hkdf.Key(sha256.New, token, transcript.Sum(nil), meshTag+"/bootstrap", 32)
	if err != nil {
		return nil, fmt.Errorf("derive Key Mesh bootstrap secret: %w", err)
	}
	return secret, nil
}

// NewInitiatorSession starts the side that accepted the invitation. It knows
// the responder's key from the handshake and sends first.
func NewInitiatorSession(secret []byte, self *Identity, remote PublicKey) (*Session, error) {
	session, err := newSession(secret, self)
	if err != nil {
		return nil, err
	}
	remoteBinary, err := remote.Binary()
	if err != nil {
		session.Destroy()
		return nil, fmt.Errorf("responder key: %w", err)
	}
	session.remote = remoteBinary
	return session, nil
}

// NewResponderSession starts the side that issued the invitation. It can send
// once the initiator's first envelope has been opened.
func NewResponderSession(secret []byte, self *Identity) (*Session, error) {
	return newSession(secret, self)
}

func newSession(secret []byte, self *Identity) (*Session, error) {
	if len(secret) != 32 {
		return nil, fmt.Errorf("Key Mesh secret must be 32 bytes")
	}
	private, err := self.PrivateBytes()
	if err != nil {
		return nil, err
	}
	publicKey, err := self.PublicKey()
	if err != nil {
		clear(private)
		return nil, err
	}
	publicBinary, err := publicKey.Binary()
	if err != nil {
		clear(private)
		return nil, err
	}
	return &Session{
		rootKey: append([]byte(nil), secret...),
		self:    private,
		selfPub: publicBinary,
		skipped: make(map[string][]byte),
	}, nil
}

// CanSend reports whether Seal can be used (the responder must first receive).
func (s *Session) CanSend() bool { return s != nil && s.remote != nil }

// Seal encrypts payload as one fixed-size envelope and advances the sending
// chain. A new hybrid ratchet key pair is generated whenever the peer has
// spoken since our last send.
func (s *Session) Seal(packetType PacketType, payload []byte) ([]byte, error) {
	code, err := packetCode(packetType)
	if err != nil {
		return nil, err
	}
	if len(payload) > MaxMeshPayloadSize {
		return nil, ErrMessageTooLarge
	}
	next := s.clone()
	defer next.Destroy()
	if next.sendChain == nil {
		if next.remote == nil {
			return nil, ErrSessionNotReady
		}
		if err := next.startSendEpoch(); err != nil {
			return nil, err
		}
	}
	chain, messageKey, err := kdfChain(next.sendChain)
	if err != nil {
		return nil, err
	}
	clear(next.sendChain)
	next.sendChain = chain
	n := next.sendN
	next.sendN++

	header := meshHeader{pub: next.selfPub, ct: next.sendCT, prevN: next.prevN, n: n}.encode()
	inner := make([]byte, meshInnerSize)
	defer clear(inner)
	inner[0] = code
	binary.BigEndian.PutUint16(inner[1:3], uint16(len(payload)))
	copy(inner[3:], payload)
	if _, err := rand.Read(inner[3+len(payload):]); err != nil {
		clear(messageKey)
		return nil, fmt.Errorf("generate Key Mesh padding: %w", err)
	}
	ciphertext, err := meshAEAD(messageKey, func(aead cipher.AEAD, nonce []byte) ([]byte, error) {
		return aead.Seal(nil, nonce, inner, header), nil
	})
	if err != nil {
		return nil, err
	}
	raw := append(header, ciphertext...)
	if len(raw) != meshBinarySize {
		return nil, fmt.Errorf("Key Mesh envelope is %d bytes, want %d", len(raw), meshBinarySize)
	}
	encoded := make([]byte, 0, MeshEnvelopeSize)
	encoded = append(encoded, MeshEnvelopePrefix...)
	encoded = base64.StdEncoding.AppendEncode(encoded, raw)
	s.adopt(next)
	return encoded, nil
}

// Open authenticates and decrypts one envelope and advances the receiving
// chain. Every message key is used once and wiped, so opening the same
// envelope twice fails with ErrMeshReplay (or an authentication error).
func (s *Session) Open(encoded []byte) (PacketType, []byte, error) {
	raw, err := decodeMeshEnvelope(encoded)
	if err != nil {
		return "", nil, err
	}
	header, err := parseMeshHeader(raw[:meshHeaderSize])
	if err != nil {
		return "", nil, err
	}
	next := s.clone()
	defer next.Destroy()

	var messageKey []byte
	id := skippedID(header.pub, header.n)
	if key, ok := next.skipped[id]; ok {
		messageKey = append([]byte(nil), key...)
		next.dropSkipped(id)
	} else {
		if !bytes.Equal(header.pub, next.recvPub) {
			// Cwtch re-sends unacknowledged messages on reconnect; an envelope
			// from an epoch we already left has no key any more.
			if next.seenEpoch(header.pub) {
				return "", nil, ErrMeshReplay
			}
			if err := next.skipTo(header.prevN); err != nil {
				return "", nil, err
			}
			if err := next.receiveEpoch(header); err != nil {
				return "", nil, err
			}
		}
		if header.n < next.recvN {
			return "", nil, ErrMeshReplay
		}
		if err := next.skipTo(header.n); err != nil {
			return "", nil, err
		}
		chain, key, err := kdfChain(next.recvChain)
		if err != nil {
			return "", nil, err
		}
		clear(next.recvChain)
		next.recvChain = chain
		next.recvN++
		messageKey = key
	}

	inner, err := meshAEAD(messageKey, func(aead cipher.AEAD, nonce []byte) ([]byte, error) {
		return aead.Open(nil, nonce, raw[meshHeaderSize:], raw[:meshHeaderSize])
	})
	if err != nil {
		return "", nil, fmt.Errorf("%w: Key Mesh authentication failed", ErrInvalidEnvelope)
	}
	defer clear(inner)
	packetType, err := packetTypeFromCode(inner[0])
	if err != nil {
		return "", nil, err
	}
	size := int(binary.BigEndian.Uint16(inner[1:3]))
	if size > MaxMeshPayloadSize {
		return "", nil, fmt.Errorf("%w: invalid Key Mesh payload size", ErrInvalidEnvelope)
	}
	payload := append([]byte(nil), inner[3:3+size]...)
	s.adopt(next)
	return packetType, payload, nil
}

// LooksLikeMeshEnvelope reports whether encoded has the Key Mesh envelope
// shape (it does not authenticate it).
func LooksLikeMeshEnvelope(encoded []byte) bool {
	return len(encoded) == MeshEnvelopeSize && bytes.HasPrefix(encoded, []byte(MeshEnvelopePrefix))
}

// Destroy wipes every key held by the session.
func (s *Session) Destroy() {
	if s == nil {
		return
	}
	for _, field := range [][]byte{s.rootKey, s.self, s.sendChain, s.recvChain} {
		clear(field)
	}
	for _, key := range s.skipped {
		clear(key)
	}
	*s = Session{}
}

func (s *Session) startSendEpoch() error {
	remote, err := PublicKeyFromBinary(s.remote)
	if err != nil {
		return err
	}
	encapsulationKey, err := mlkem.NewEncapsulationKey768(remote.MLKEM)
	if err != nil {
		return fmt.Errorf("peer ratchet ML-KEM key: %w", err)
	}
	remoteX, err := ecdh.X25519().NewPublicKey(remote.X25519)
	if err != nil {
		return fmt.Errorf("peer ratchet X25519 key: %w", err)
	}
	ratchet, err := GenerateIdentity()
	if err != nil {
		return err
	}
	ratchetPrivate, err := ratchet.PrivateBytes()
	if err != nil {
		return err
	}
	ratchetPublic, err := ratchet.PublicKey()
	if err != nil {
		clear(ratchetPrivate)
		return err
	}
	ratchetBinary, err := ratchetPublic.Binary()
	if err != nil {
		clear(ratchetPrivate)
		return err
	}
	kemSecret, ciphertext := encapsulationKey.Encapsulate()
	defer clear(kemSecret)
	xSecret, err := ratchet.xPrivate.ECDH(remoteX)
	if err != nil {
		clear(ratchetPrivate)
		return fmt.Errorf("Key Mesh X25519 agreement: %w", err)
	}
	defer clear(xSecret)
	rootKey, chainKey, err := kdfRoot(s.rootKey, kemSecret, xSecret, ciphertext, ratchetBinary, s.remote)
	if err != nil {
		clear(ratchetPrivate)
		return err
	}
	clear(s.rootKey)
	clear(s.self)
	clear(s.sendChain)
	s.rootKey = rootKey
	s.self = ratchetPrivate
	s.selfPub = ratchetBinary
	s.sendChain = chainKey
	s.sendCT = ciphertext
	s.prevN = s.sendN
	s.sendN = 0
	return nil
}

func (s *Session) receiveEpoch(header meshHeader) error {
	self, err := IdentityFromPrivateBytes(s.self)
	if err != nil {
		return err
	}
	sender, err := PublicKeyFromBinary(header.pub)
	if err != nil {
		return err
	}
	senderX, err := ecdh.X25519().NewPublicKey(sender.X25519)
	if err != nil {
		return fmt.Errorf("%w: invalid ratchet X25519 key", ErrInvalidEnvelope)
	}
	kemSecret, err := self.kemPrivate.Decapsulate(header.ct)
	if err != nil {
		return fmt.Errorf("%w: ML-KEM decapsulation failed", ErrInvalidEnvelope)
	}
	defer clear(kemSecret)
	xSecret, err := self.xPrivate.ECDH(senderX)
	if err != nil {
		return fmt.Errorf("%w: X25519 agreement failed", ErrInvalidEnvelope)
	}
	defer clear(xSecret)
	rootKey, chainKey, err := kdfRoot(s.rootKey, kemSecret, xSecret, header.ct, header.pub, s.selfPub)
	if err != nil {
		return err
	}
	clear(s.rootKey)
	clear(s.recvChain)
	clear(s.sendChain)
	s.rememberEpoch(header.pub)
	s.rootKey = rootKey
	s.recvChain = chainKey
	s.recvPub = append([]byte(nil), header.pub...)
	s.recvN = 0
	s.remote = append([]byte(nil), header.pub...)
	// Our next send starts a new epoch with a fresh ratchet key pair.
	s.sendChain = nil
	s.sendCT = nil
	return nil
}

// skipTo stores the message keys of the current receive epoch up to (not
// including) message number until, for messages that arrive out of order.
func (s *Session) skipTo(until uint32) error {
	if s.recvChain == nil {
		return nil
	}
	if until < s.recvN {
		return nil
	}
	if until-s.recvN > maxSkippedPerStep {
		return fmt.Errorf("%w: too many skipped Key Mesh messages", ErrInvalidEnvelope)
	}
	for s.recvN < until {
		chain, key, err := kdfChain(s.recvChain)
		if err != nil {
			return err
		}
		clear(s.recvChain)
		s.recvChain = chain
		s.storeSkipped(skippedID(s.recvPub, s.recvN), key)
		s.recvN++
	}
	return nil
}

func epochFingerprint(publicKey []byte) string {
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:16])
}

func (s *Session) seenEpoch(publicKey []byte) bool {
	fingerprint := epochFingerprint(publicKey)
	for _, seen := range s.seen {
		if seen == fingerprint {
			return true
		}
	}
	return false
}

func (s *Session) rememberEpoch(publicKey []byte) {
	s.seen = append(s.seen, epochFingerprint(publicKey))
	if len(s.seen) > maxSeenEpochs {
		s.seen = append([]string(nil), s.seen[len(s.seen)-maxSeenEpochs:]...)
	}
}

func (s *Session) storeSkipped(id string, key []byte) {
	if s.skipped == nil {
		s.skipped = make(map[string][]byte)
	}
	s.skipped[id] = key
	s.order = append(s.order, id)
	for len(s.order) > maxStoredSkipped {
		oldest := s.order[0]
		s.order = s.order[1:]
		if key, ok := s.skipped[oldest]; ok {
			clear(key)
			delete(s.skipped, oldest)
		}
	}
}

func (s *Session) dropSkipped(id string) {
	if key, ok := s.skipped[id]; ok {
		clear(key)
		delete(s.skipped, id)
	}
	for index, entry := range s.order {
		if entry == id {
			s.order = append(s.order[:index:index], s.order[index+1:]...)
			break
		}
	}
}

func (s *Session) clone() *Session {
	copyBytes := func(value []byte) []byte {
		if value == nil {
			return nil
		}
		return append([]byte(nil), value...)
	}
	next := &Session{
		rootKey:   copyBytes(s.rootKey),
		self:      copyBytes(s.self),
		selfPub:   copyBytes(s.selfPub),
		remote:    copyBytes(s.remote),
		sendChain: copyBytes(s.sendChain),
		sendCT:    copyBytes(s.sendCT),
		sendN:     s.sendN,
		prevN:     s.prevN,
		recvChain: copyBytes(s.recvChain),
		recvPub:   copyBytes(s.recvPub),
		recvN:     s.recvN,
		skipped:   make(map[string][]byte, len(s.skipped)),
		order:     append([]string(nil), s.order...),
		seen:      append([]string(nil), s.seen...),
	}
	for id, key := range s.skipped {
		next.skipped[id] = copyBytes(key)
	}
	return next
}

// adopt replaces the session with next, wiping the replaced keys, and leaves
// next empty so its deferred Destroy is a no-op.
func (s *Session) adopt(next *Session) {
	s.Destroy()
	*s = *next
	*next = Session{}
}

type sessionRecord struct {
	Version   int               `json:"v"`
	RootKey   []byte            `json:"rk"`
	Self      []byte            `json:"self"`
	SelfPub   []byte            `json:"self_pub"`
	Remote    []byte            `json:"remote,omitempty"`
	SendChain []byte            `json:"cks,omitempty"`
	SendCT    []byte            `json:"ct,omitempty"`
	SendN     uint32            `json:"ns"`
	PrevN     uint32            `json:"pn"`
	RecvChain []byte            `json:"ckr,omitempty"`
	RecvPub   []byte            `json:"recv_pub,omitempty"`
	RecvN     uint32            `json:"nr"`
	Skipped   map[string][]byte `json:"skipped,omitempty"`
	Order     []string          `json:"order,omitempty"`
	Seen      []string          `json:"seen,omitempty"`
}

// Marshal serializes the session for encrypted (SQLCipher) storage. The
// caller must wipe the returned bytes after use.
func (s *Session) Marshal() ([]byte, error) {
	if s == nil || s.rootKey == nil {
		return nil, fmt.Errorf("Key Mesh session is empty")
	}
	return json.Marshal(sessionRecord{
		Version: 1, RootKey: s.rootKey, Self: s.self, SelfPub: s.selfPub,
		Remote: s.remote, SendChain: s.sendChain, SendCT: s.sendCT,
		SendN: s.sendN, PrevN: s.prevN, RecvChain: s.recvChain,
		RecvPub: s.recvPub, RecvN: s.recvN, Skipped: s.skipped, Order: s.order,
		Seen: s.seen,
	})
}

// UnmarshalSession restores a session produced by Marshal.
func UnmarshalSession(encoded []byte) (*Session, error) {
	var record sessionRecord
	if err := json.Unmarshal(encoded, &record); err != nil {
		return nil, fmt.Errorf("decode Key Mesh session: %w", err)
	}
	if record.Version != 1 || len(record.RootKey) != 32 || len(record.SelfPub) != hybridPublicKeySize {
		return nil, fmt.Errorf("decode Key Mesh session: invalid record")
	}
	if _, err := IdentityFromPrivateBytes(record.Self); err != nil {
		return nil, fmt.Errorf("decode Key Mesh session: %w", err)
	}
	session := &Session{
		rootKey: record.RootKey, self: record.Self, selfPub: record.SelfPub,
		remote: record.Remote, sendChain: record.SendChain, sendCT: record.SendCT,
		sendN: record.SendN, prevN: record.PrevN, recvChain: record.RecvChain,
		recvPub: record.RecvPub, recvN: record.RecvN, skipped: record.Skipped,
		order: record.Order, seen: record.Seen,
	}
	if session.skipped == nil {
		session.skipped = make(map[string][]byte)
	}
	return session, nil
}

func (header meshHeader) encode() []byte {
	encoded := make([]byte, 0, meshHeaderSize)
	encoded = append(encoded, meshVersion)
	encoded = append(encoded, header.pub...)
	encoded = append(encoded, header.ct...)
	encoded = binary.BigEndian.AppendUint32(encoded, header.prevN)
	encoded = binary.BigEndian.AppendUint32(encoded, header.n)
	return encoded
}

func parseMeshHeader(encoded []byte) (meshHeader, error) {
	if len(encoded) != meshHeaderSize || encoded[0] != meshVersion {
		return meshHeader{}, fmt.Errorf("%w: unsupported Key Mesh header", ErrInvalidEnvelope)
	}
	offset := 1
	header := meshHeader{pub: encoded[offset : offset+hybridPublicKeySize]}
	offset += hybridPublicKeySize
	header.ct = encoded[offset : offset+mlkem.CiphertextSize768]
	offset += mlkem.CiphertextSize768
	header.prevN = binary.BigEndian.Uint32(encoded[offset:])
	header.n = binary.BigEndian.Uint32(encoded[offset+4:])
	return header, nil
}

func decodeMeshEnvelope(encoded []byte) ([]byte, error) {
	if !LooksLikeMeshEnvelope(encoded) {
		return nil, fmt.Errorf("%w: not a %d-byte Key Mesh envelope", ErrInvalidEnvelope, MeshEnvelopeSize)
	}
	body := encoded[len(MeshEnvelopePrefix):]
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(body)))
	count, err := base64.StdEncoding.Decode(raw, body)
	if err != nil || count != meshBinarySize {
		return nil, fmt.Errorf("%w: invalid Key Mesh encoding", ErrInvalidEnvelope)
	}
	return raw[:count], nil
}

func kdfRoot(rootKey, kemSecret, xSecret, ciphertext, senderPub, receiverPub []byte) ([]byte, []byte, error) {
	transcript := sha256.New()
	transcript.Write(ciphertext)
	transcript.Write(senderPub)
	transcript.Write(receiverPub)
	secret := make([]byte, 0, len(kemSecret)+len(xSecret))
	secret = append(secret, kemSecret...)
	secret = append(secret, xSecret...)
	defer clear(secret)
	output, err := hkdf.Key(sha256.New, secret, rootKey, meshTag+"/root/"+string(transcript.Sum(nil)), 64)
	if err != nil {
		return nil, nil, fmt.Errorf("derive Key Mesh root key: %w", err)
	}
	return output[:32:32], output[32:], nil
}

func kdfChain(chainKey []byte) ([]byte, []byte, error) {
	if len(chainKey) != 32 {
		return nil, nil, fmt.Errorf("Key Mesh chain key is missing")
	}
	output, err := hkdf.Key(sha256.New, chainKey, nil, meshTag+"/chain", 64)
	if err != nil {
		return nil, nil, fmt.Errorf("derive Key Mesh chain key: %w", err)
	}
	return output[:32:32], output[32:], nil
}

// meshAEAD expands a single-use message key into an AES-256 key and nonce,
// runs operation, and wipes the message key and the expanded material.
func meshAEAD(messageKey []byte, operation func(cipher.AEAD, []byte) ([]byte, error)) ([]byte, error) {
	defer clear(messageKey)
	material, err := hkdf.Key(sha256.New, messageKey, nil, meshTag+"/message", 32+12)
	if err != nil {
		return nil, fmt.Errorf("derive Key Mesh message key: %w", err)
	}
	defer clear(material)
	block, err := aes.NewCipher(material[:32])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return operation(aead, material[32:])
}

func skippedID(publicKey []byte, n uint32) string {
	return epochFingerprint(publicKey) + "/" + strconv.FormatUint(uint64(n), 10)
}

func packetCode(packetType PacketType) (byte, error) {
	switch packetType {
	case MessagePacket:
		return 1, nil
	case ChaffPacket:
		return 2, nil
	case ControlPacket:
		return 3, nil
	}
	return 0, fmt.Errorf("%w: unsupported packet type", ErrInvalidEnvelope)
}

func packetTypeFromCode(code byte) (PacketType, error) {
	switch code {
	case 1:
		return MessagePacket, nil
	case 2:
		return ChaffPacket, nil
	case 3:
		return ControlPacket, nil
	}
	return "", fmt.Errorf("%w: unsupported packet type", ErrInvalidEnvelope)
}
