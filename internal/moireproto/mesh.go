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
//   - Header encryption (Signal "Double Ratchet with header encryption"):
//     the ratchet header (hybrid ratchet public key, ML-KEM ciphertext, N and
//     PN) is sealed with AES-256-GCM under a per-direction header key. Every
//     root step derives, next to the new root and chain keys, the header key
//     of the following epoch in the same direction (NextHeaderKey). The first
//     two header keys come from the bootstrap secret, one per direction. The
//     receiver tries its current header key, then the next one (a new epoch),
//     then the header keys of a bounded number of past epochs (late and
//     re-delivered envelopes).
//
// Wire format: base64(nonce || AES-GCM_HK(header) || AES-GCM_MK(inner)),
// always exactly MeshEnvelopeSize characters. There is no plaintext prefix,
// version or counter: every one of the meshBinarySize decoded bytes is a
// random nonce or AES-GCM output. The text (base64) form is required by the
// transport: envelopes travel as a JSON string inside Cwtch, whose tapir
// frames are 8192 bytes, so 6144 raw binary bytes (8192 once base64 encoded)
// would not fit. The packet type (message, chaff, control, file) is inside
// the ciphertext, so all of them are indistinguishable.
//
// This construction follows the Signal Double Ratchet with header encryption,
// with the DH replaced by a hybrid KEM. It has unit tests but has NOT been
// independently audited.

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
	MeshEnvelopeSize = 6144

	meshTag                  = "moire-mesh/v2"
	meshVersion         byte = 2
	meshBinarySize           = MeshEnvelopeSize / 4 * 3 // 4608, no base64 padding
	meshNonceSize            = 12
	meshGCMTagSize           = 16
	meshHeaderPlainSize      = 1 + hybridPublicKeySize + mlkem.CiphertextSize768 + 4 + 4
	// meshHeaderSize is the encrypted header on the wire: nonce || sealed.
	meshHeaderSize = meshNonceSize + meshHeaderPlainSize + meshGCMTagSize
	meshInnerSize  = meshBinarySize - meshHeaderSize - meshGCMTagSize
	meshKeySize    = 32

	// MaxMeshPayloadSize is the largest payload one envelope can carry.
	MaxMeshPayloadSize = meshInnerSize - 3

	maxSkippedPerStep = 256
	maxStoredSkipped  = 512
	// maxPastEpochs bounds the remembered header keys of past receive epochs,
	// used to open late envelopes and to recognise re-delivered old ones
	// without any KEM work.
	maxPastEpochs = 32

	sessionRecordVersion = 2
)

// ControlPacket carries protocol-internal content (for example the session
// confirmation that lets the responder start sending).
const ControlPacket PacketType = "ctl"

var (
	ErrSessionNotReady = errors.New("MOIRÉ secure session is not established yet")
	ErrMeshReplay      = errors.New("MOIRÉ message was already received or its key was discarded")
	// ErrLegacySession is returned for a stored session from MOIRÉ 3.x, whose
	// envelopes had plaintext headers. It cannot be upgraded in place: both
	// sides must invite each other again.
	ErrLegacySession = errors.New("this Key Mesh session predates header encryption; burn the contact and invite it again")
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

	headerSend     []byte // HKs: seals the headers of the current send epoch
	nextHeaderSend []byte // NHKs: header key of our next send epoch
	headerRecv     []byte // HKr: opens the headers of the current receive epoch
	nextHeaderRecv []byte // NHKr: opens the first header of the peer's next epoch
	past           []pastEpoch
}

// pastEpoch remembers a receive epoch we have left: its header key (to open
// late or re-delivered envelopes) and the fingerprint of its ratchet key.
type pastEpoch struct {
	ID        string `json:"id"`
	HeaderKey []byte `json:"hk"`
}

// headerSource says which header key opened an envelope's header.
type headerSource int

const (
	headerCurrent headerSource = iota
	headerNext
	headerPast
)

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
	session, err := newSession(secret, self, true)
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
	return newSession(secret, self, false)
}

// newSession derives, from the bootstrap secret, the first root key and the
// first header key of each direction (initiator->responder and back).
func newSession(secret []byte, self *Identity, initiator bool) (*Session, error) {
	if len(secret) != meshKeySize {
		return nil, fmt.Errorf("Key Mesh secret must be 32 bytes")
	}
	material, err := hkdf.Key(sha256.New, secret, nil, meshTag+"/bootstrap-keys", 3*meshKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive Key Mesh bootstrap keys: %w", err)
	}
	rootKey := append([]byte(nil), material[:meshKeySize]...)
	toResponder := append([]byte(nil), material[meshKeySize:2*meshKeySize]...)
	toInitiator := append([]byte(nil), material[2*meshKeySize:]...)
	clear(material)
	wipe := func() { clear(rootKey); clear(toResponder); clear(toInitiator) }

	private, err := self.PrivateBytes()
	if err != nil {
		wipe()
		return nil, err
	}
	publicKey, err := self.PublicKey()
	if err != nil {
		clear(private)
		wipe()
		return nil, err
	}
	publicBinary, err := publicKey.Binary()
	if err != nil {
		clear(private)
		wipe()
		return nil, err
	}
	session := &Session{
		rootKey: rootKey,
		self:    private,
		selfPub: publicBinary,
		skipped: make(map[string][]byte),
	}
	if initiator {
		session.nextHeaderSend, session.nextHeaderRecv = toResponder, toInitiator
	} else {
		session.nextHeaderSend, session.nextHeaderRecv = toInitiator, toResponder
	}
	return session, nil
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

	plainHeader := meshHeader{pub: next.selfPub, ct: next.sendCT, prevN: next.prevN, n: n}.encode()
	header, err := sealHeader(next.headerSend, plainHeader)
	clear(plainHeader)
	if err != nil {
		clear(messageKey)
		return nil, err
	}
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
	encoded := base64.StdEncoding.AppendEncode(make([]byte, 0, MeshEnvelopeSize), raw)
	if len(encoded) != MeshEnvelopeSize {
		return nil, fmt.Errorf("Key Mesh envelope is %d characters, want %d", len(encoded), MeshEnvelopeSize)
	}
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
	header, source, err := s.openHeader(raw[:meshHeaderSize])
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
		switch source {
		case headerPast:
			// Cwtch re-sends unacknowledged messages on reconnect; an envelope
			// from an epoch we already left has no key any more.
			return "", nil, ErrMeshReplay
		case headerCurrent:
			if !bytes.Equal(header.pub, next.recvPub) {
				return "", nil, fmt.Errorf("%w: Key Mesh header does not match its epoch", ErrInvalidEnvelope)
			}
		case headerNext:
			if bytes.Equal(header.pub, next.recvPub) || next.pastEpoch(header.pub) {
				return "", nil, fmt.Errorf("%w: Key Mesh ratchet key reused", ErrInvalidEnvelope)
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
// shape: exactly MeshEnvelopeSize characters of the standard base64 alphabet
// (no padding is ever needed). It does not authenticate it.
func LooksLikeMeshEnvelope(encoded []byte) bool {
	if len(encoded) != MeshEnvelopeSize {
		return false
	}
	for _, c := range encoded {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
		default:
			return false
		}
	}
	return true
}

// Destroy wipes every key held by the session.
func (s *Session) Destroy() {
	if s == nil {
		return
	}
	for _, field := range [][]byte{
		s.rootKey, s.self, s.sendChain, s.recvChain,
		s.headerSend, s.nextHeaderSend, s.headerRecv, s.nextHeaderRecv,
	} {
		clear(field)
	}
	for _, key := range s.skipped {
		clear(key)
	}
	for _, epoch := range s.past {
		clear(epoch.HeaderKey)
	}
	*s = Session{}
}

// openHeader decrypts an encrypted header with the current receive header
// key, the next one (a new epoch) or a past epoch's, without changing s.
func (s *Session) openHeader(sealed []byte) (meshHeader, headerSource, error) {
	try := func(key []byte) (meshHeader, bool) {
		if len(key) != meshKeySize {
			return meshHeader{}, false
		}
		plain, err := openHeaderWith(key, sealed)
		if err != nil {
			return meshHeader{}, false
		}
		header, err := parseMeshHeader(plain)
		return header, err == nil
	}
	if header, ok := try(s.headerRecv); ok {
		return header, headerCurrent, nil
	}
	if header, ok := try(s.nextHeaderRecv); ok {
		return header, headerNext, nil
	}
	for index := len(s.past) - 1; index >= 0; index-- {
		if header, ok := try(s.past[index].HeaderKey); ok && epochFingerprint(header.pub) == s.past[index].ID {
			return header, headerPast, nil
		}
	}
	return meshHeader{}, 0, fmt.Errorf("%w: Key Mesh header authentication failed", ErrInvalidEnvelope)
}

// sealHeader encrypts a plaintext header: nonce || AES-256-GCM(header).
func sealHeader(key, plain []byte) ([]byte, error) {
	if len(key) != meshKeySize {
		return nil, fmt.Errorf("Key Mesh header key is missing")
	}
	aead, err := headerAEAD(key)
	if err != nil {
		return nil, err
	}
	sealed := make([]byte, meshNonceSize, meshHeaderSize)
	if _, err := rand.Read(sealed); err != nil {
		return nil, fmt.Errorf("generate Key Mesh header nonce: %w", err)
	}
	sealed = aead.Seal(sealed, sealed[:meshNonceSize], plain, []byte(meshTag+"/header"))
	if len(sealed) != meshHeaderSize {
		return nil, fmt.Errorf("Key Mesh header is %d bytes, want %d", len(sealed), meshHeaderSize)
	}
	return sealed, nil
}

func openHeaderWith(key, sealed []byte) ([]byte, error) {
	if len(sealed) != meshHeaderSize {
		return nil, ErrInvalidEnvelope
	}
	aead, err := headerAEAD(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, sealed[:meshNonceSize], sealed[meshNonceSize:], []byte(meshTag+"/header"))
}

func headerAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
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
	if len(s.nextHeaderSend) != meshKeySize {
		clear(ratchetPrivate)
		return fmt.Errorf("Key Mesh next header key is missing")
	}
	rootKey, chainKey, nextHeader, err := kdfRoot(s.rootKey, kemSecret, xSecret, ciphertext, ratchetBinary, s.remote)
	if err != nil {
		clear(ratchetPrivate)
		return err
	}
	clear(s.rootKey)
	clear(s.self)
	clear(s.sendChain)
	clear(s.headerSend)
	s.rootKey = rootKey
	s.self = ratchetPrivate
	s.selfPub = ratchetBinary
	s.sendChain = chainKey
	s.sendCT = ciphertext
	// HKs = NHKs; NHKs = the header key derived with this epoch.
	s.headerSend = s.nextHeaderSend
	s.nextHeaderSend = nextHeader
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
	rootKey, chainKey, nextHeader, err := kdfRoot(s.rootKey, kemSecret, xSecret, header.ct, header.pub, s.selfPub)
	if err != nil {
		return err
	}
	clear(s.rootKey)
	clear(s.recvChain)
	clear(s.sendChain)
	if s.recvPub != nil && s.headerRecv != nil {
		s.rememberEpoch(s.recvPub, s.headerRecv)
	} else {
		clear(s.headerRecv)
	}
	// HKr = NHKr; NHKr = the header key the peer derived with this epoch.
	s.headerRecv = s.nextHeaderRecv
	s.nextHeaderRecv = nextHeader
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

func (s *Session) pastEpoch(publicKey []byte) bool {
	fingerprint := epochFingerprint(publicKey)
	for _, epoch := range s.past {
		if epoch.ID == fingerprint {
			return true
		}
	}
	return false
}

// rememberEpoch keeps the header key of a receive epoch we are leaving; it
// takes ownership of headerKey.
func (s *Session) rememberEpoch(publicKey, headerKey []byte) {
	s.past = append(s.past, pastEpoch{ID: epochFingerprint(publicKey), HeaderKey: headerKey})
	if extra := len(s.past) - maxPastEpochs; extra > 0 {
		for _, epoch := range s.past[:extra] {
			clear(epoch.HeaderKey)
		}
		s.past = append([]pastEpoch(nil), s.past[extra:]...)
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

		headerSend:     copyBytes(s.headerSend),
		nextHeaderSend: copyBytes(s.nextHeaderSend),
		headerRecv:     copyBytes(s.headerRecv),
		nextHeaderRecv: copyBytes(s.nextHeaderRecv),
		past:           make([]pastEpoch, len(s.past)),
	}
	for id, key := range s.skipped {
		next.skipped[id] = copyBytes(key)
	}
	for index, epoch := range s.past {
		next.past[index] = pastEpoch{ID: epoch.ID, HeaderKey: copyBytes(epoch.HeaderKey)}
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

	HeaderSend     []byte      `json:"hks,omitempty"`
	NextHeaderSend []byte      `json:"nhks"`
	HeaderRecv     []byte      `json:"hkr,omitempty"`
	NextHeaderRecv []byte      `json:"nhkr"`
	Past           []pastEpoch `json:"past,omitempty"`
}

// Marshal serializes the session for encrypted (SQLCipher) storage. The
// caller must wipe the returned bytes after use.
func (s *Session) Marshal() ([]byte, error) {
	if s == nil || s.rootKey == nil {
		return nil, fmt.Errorf("Key Mesh session is empty")
	}
	return json.Marshal(sessionRecord{
		Version: sessionRecordVersion, RootKey: s.rootKey, Self: s.self, SelfPub: s.selfPub,
		Remote: s.remote, SendChain: s.sendChain, SendCT: s.sendCT,
		SendN: s.sendN, PrevN: s.prevN, RecvChain: s.recvChain,
		RecvPub: s.recvPub, RecvN: s.recvN, Skipped: s.skipped, Order: s.order,
		HeaderSend: s.headerSend, NextHeaderSend: s.nextHeaderSend,
		HeaderRecv: s.headerRecv, NextHeaderRecv: s.nextHeaderRecv, Past: s.past,
	})
}

// UnmarshalSession restores a session produced by Marshal.
func UnmarshalSession(encoded []byte) (*Session, error) {
	var record sessionRecord
	if err := json.Unmarshal(encoded, &record); err != nil {
		return nil, fmt.Errorf("decode Key Mesh session: %w", err)
	}
	if record.Version == 1 {
		return nil, ErrLegacySession
	}
	validKey := func(key []byte, optional bool) bool {
		return len(key) == meshKeySize || (optional && key == nil)
	}
	if record.Version != sessionRecordVersion || len(record.RootKey) != meshKeySize ||
		len(record.SelfPub) != hybridPublicKeySize ||
		!validKey(record.NextHeaderSend, false) || !validKey(record.NextHeaderRecv, false) ||
		!validKey(record.HeaderSend, true) || !validKey(record.HeaderRecv, true) ||
		len(record.Past) > maxPastEpochs {
		return nil, fmt.Errorf("decode Key Mesh session: invalid record")
	}
	for _, epoch := range record.Past {
		if !validKey(epoch.HeaderKey, false) {
			return nil, fmt.Errorf("decode Key Mesh session: invalid record")
		}
	}
	if _, err := IdentityFromPrivateBytes(record.Self); err != nil {
		return nil, fmt.Errorf("decode Key Mesh session: %w", err)
	}
	session := &Session{
		rootKey: record.RootKey, self: record.Self, selfPub: record.SelfPub,
		remote: record.Remote, sendChain: record.SendChain, sendCT: record.SendCT,
		sendN: record.SendN, prevN: record.PrevN, recvChain: record.RecvChain,
		recvPub: record.RecvPub, recvN: record.RecvN, skipped: record.Skipped,
		order:      record.Order,
		headerSend: record.HeaderSend, nextHeaderSend: record.NextHeaderSend,
		headerRecv: record.HeaderRecv, nextHeaderRecv: record.NextHeaderRecv,
		past: record.Past,
	}
	if session.skipped == nil {
		session.skipped = make(map[string][]byte)
	}
	return session, nil
}

func (header meshHeader) encode() []byte {
	encoded := make([]byte, 0, meshHeaderPlainSize)
	encoded = append(encoded, meshVersion)
	encoded = append(encoded, header.pub...)
	encoded = append(encoded, header.ct...)
	encoded = binary.BigEndian.AppendUint32(encoded, header.prevN)
	encoded = binary.BigEndian.AppendUint32(encoded, header.n)
	return encoded
}

func parseMeshHeader(encoded []byte) (meshHeader, error) {
	if len(encoded) != meshHeaderPlainSize || encoded[0] != meshVersion {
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
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	count, err := base64.StdEncoding.Decode(raw, encoded)
	if err != nil || count != meshBinarySize {
		return nil, fmt.Errorf("%w: invalid Key Mesh encoding", ErrInvalidEnvelope)
	}
	return raw[:count], nil
}

// kdfRoot mixes one hybrid key agreement into the root key and returns the
// new root key, the chain key of the epoch and the header key of the next
// epoch in the same direction.
func kdfRoot(rootKey, kemSecret, xSecret, ciphertext, senderPub, receiverPub []byte) ([]byte, []byte, []byte, error) {
	transcript := sha256.New()
	transcript.Write(ciphertext)
	transcript.Write(senderPub)
	transcript.Write(receiverPub)
	secret := make([]byte, 0, len(kemSecret)+len(xSecret))
	secret = append(secret, kemSecret...)
	secret = append(secret, xSecret...)
	defer clear(secret)
	output, err := hkdf.Key(sha256.New, secret, rootKey, meshTag+"/root/"+string(transcript.Sum(nil)), 3*meshKeySize)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("derive Key Mesh root key: %w", err)
	}
	return output[:32:32], output[32:64:64], output[64:], nil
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
	case FileManifestPacket:
		return 4, nil
	case FileChunkPacket:
		return 5, nil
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
	case 4:
		return FileManifestPacket, nil
	case 5:
		return FileChunkPacket, nil
	}
	return "", fmt.Errorf("%w: unsupported packet type", ErrInvalidEnvelope)
}
