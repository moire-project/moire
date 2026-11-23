package cwtch

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	cwtchapp "cwtch.im/cwtch/app"
	"cwtch.im/cwtch/event"
	"cwtch.im/cwtch/model"
	"cwtch.im/cwtch/model/attr"
	"cwtch.im/cwtch/model/constants"
	"cwtch.im/cwtch/peer"
	"cwtch.im/cwtch/protocol/connections"
	"cwtch.im/cwtch/settings"
	"git.openprivacy.ca/openprivacy/connectivity"
	cwtchtor "git.openprivacy.ca/openprivacy/connectivity/tor"
	_ "git.openprivacy.ca/openprivacy/go-sqlcipher"
	"moire/internal/moireproto"
	"moire/privacy"
)

const peerKeyExchangeTimeout = 15 * time.Second

type officialCore struct {
	mu   sync.Mutex
	app  cwtchapp.Application
	acn  connectivity.ACN
	root string

	activeAddress string
	activePeer    peer.CwtchPeer
	protoMu       sync.RWMutex
	identity      *moireproto.Identity
	peerKeys      map[string]moireproto.PublicKey
	peerKeyReady  chan struct{}
	coverMu       sync.RWMutex
	coverEnabled  bool
	chaffSent     int64
	chaffFiltered int64
	coverCancel   context.CancelFunc
	coverDone     chan struct{}
	expiryCancel  context.CancelFunc
	expiryDone    chan struct{}
	expiryMu      sync.Mutex
	expiring      map[expiringMessageKey]int64
	eventQueue    event.Queue
	eventCancel   context.CancelFunc
	eventWG       sync.WaitGroup
	events        chan Event
	lock          *instanceLock
}

var _ Core = (*officialCore)(nil)

func NewOfficialCore() Core {
	return &officialCore{
		events:       make(chan Event, 64),
		peerKeyReady: make(chan struct{}, 1),
	}
}

func (core *officialCore) Start(ctx context.Context, config CoreConfig) error {
	core.mu.Lock()
	defer core.mu.Unlock()

	if core.app != nil || core.acn != nil {
		return fmt.Errorf("official Cwtch core is already started")
	}
	if ctx == nil {
		return fmt.Errorf("start context is required")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start official Cwtch core: %w", err)
	}
	if config.TorExecutable == "" {
		return fmt.Errorf("Tor executable path is required")
	}
	proxy, err := validateTorSocks5Proxy(config.TorSocks5Proxy)
	if err != nil {
		return err
	}
	config.TorSocks5Proxy = proxy
	if core.events == nil {
		core.events = make(chan Event, 64)
	}
	torExecutable, err := exec.LookPath(config.TorExecutable)
	if err != nil {
		return fmt.Errorf("find Tor executable: %w", err)
	}
	torExecutable, err = filepath.Abs(torExecutable)
	if err != nil {
		return fmt.Errorf("resolve Tor executable: %w", err)
	}

	torDirectory, err := isolatedTorDirectory(config.DataDirectory, config.TorDirectory)
	if err != nil {
		return err
	}
	lock, err := acquireInstanceLock(config.DataDirectory)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(torDirectory, 0700); err != nil {
		lock.Release()
		return fmt.Errorf("create Cwtch Tor directory: %w", err)
	}
	acn, err := startIsolatedTor(ctx, config.DataDirectory, torDirectory, torExecutable, config.TorSocks5Proxy)
	if err != nil {
		lock.Release()
		return err
	}
	if err := ctx.Err(); err != nil {
		acn.Close()
		lock.Release()
		return fmt.Errorf("start official Cwtch core: %w", err)
	}

	globalSettings, err := settings.InitGlobalSettingsFile(config.DataDirectory, cwtchapp.DefactoPasswordForUnencryptedProfiles)
	if err != nil {
		acn.Close()
		lock.Release()
		return fmt.Errorf("initialize Cwtch global settings: %w", err)
	}
	core.app = cwtchapp.NewApp(acn, config.DataDirectory, globalSettings)
	core.acn = acn
	core.root = config.DataDirectory
	core.lock = lock
	return nil
}

const torStartAttempts = 3

// isolatedTorDirectory returns the absolute Tor directory (torrc + Tor
// DataDirectory) and verifies that it lives inside the MOIRÉ data root, so an
// instance started with its own MOIRE_DATA_DIR never shares Tor state, lock
// files or onion-service keys with another instance.
func isolatedTorDirectory(root, torDirectory string) (string, error) {
	if root == "" || torDirectory == "" {
		return "", fmt.Errorf("MOIRÉ data and Tor directories are required")
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve MOIRÉ data directory: %w", err)
	}
	absoluteTor, err := filepath.Abs(torDirectory)
	if err != nil {
		return "", fmt.Errorf("resolve Cwtch Tor directory: %w", err)
	}
	relative, err := filepath.Rel(absoluteRoot, absoluteTor)
	if err != nil || relative == "." || relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return "", fmt.Errorf("Cwtch Tor directory %q must be inside the MOIRÉ data directory %q", absoluteTor, absoluteRoot)
	}
	return absoluteTor, nil
}

// startIsolatedTor launches a Tor process owned by this MOIRÉ instance.
// SOCKS and control ports are always picked by the kernel from free loopback
// ports (never the 9050/9051 defaults), so several instances can run side by
// side. Reserving a port and handing it to Tor is inherently racy, so a start
// that fails is retried with freshly reserved ports.
func startIsolatedTor(ctx context.Context, root, torDirectory, torExecutable, socks5Proxy string) (connectivity.ACN, error) {
	var lastErr error
	for attempt := 1; attempt <= torStartAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("start official Cwtch core: %w", err)
		}
		controlPort, socksPort, err := reserveLoopbackPorts()
		if err != nil {
			return nil, err
		}
		var controlPasswordBytes [32]byte
		if _, err := rand.Read(controlPasswordBytes[:]); err != nil {
			return nil, fmt.Errorf("generate Tor control password: %w", err)
		}
		controlPassword := hex.EncodeToString(controlPasswordBytes[:])
		if err := writeIsolatedTorrc(torDirectory, controlPort, socksPort, controlPassword, socks5Proxy); err != nil {
			return nil, err
		}
		acn, err := cwtchtor.NewTorACNWithAuth(
			root,
			torExecutable,
			torDirectory,
			controlPort,
			cwtchtor.HashedPasswordAuthenticator{Password: controlPassword},
		)
		if err == nil {
			return acn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("start Cwtch Tor ACN after %d attempts: %w", torStartAttempts, lastErr)
}

func writeIsolatedTorrc(torDirectory string, controlPort, socksPort int, controlPassword, socks5Proxy string) error {
	torrc := cwtchtor.NewTorrc().
		WithSocksPort(socksPort).
		WithOnionTrafficOnly().
		WithControlPort(controlPort).
		WithHashedPassword(controlPassword).
		WithCustom([]string{
			"ClientOnly 1",
			"DataDirectory " + strconv.Quote(torDirectory),
		})
	if socks5Proxy != "" {
		torrc.WithCustom([]string{"Socks5Proxy " + socks5Proxy})
	}
	if err := torrc.Build(filepath.Join(torDirectory, "torrc")); err != nil {
		return fmt.Errorf("write Cwtch Tor configuration: %w", err)
	}
	return nil
}

func (core *officialCore) OpenProfile(ctx context.Context, profileID string) (ProfileInfo, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	if core.app == nil {
		return ProfileInfo{}, ErrCoreNotStarted
	}
	if ctx == nil {
		return ProfileInfo{}, fmt.Errorf("open-profile context is required")
	}
	if err := ctx.Err(); err != nil {
		return ProfileInfo{}, err
	}
	profile := core.app.GetPeer(profileID)
	if profile == nil {
		return ProfileInfo{}, fmt.Errorf("Cwtch profile %q is not loaded", profileID)
	}
	address, ok := profile.GetScopedZonedAttribute(attr.PublicScope, attr.ProfileZone, constants.Onion)
	if !ok || address == "" {
		return ProfileInfo{}, fmt.Errorf("Cwtch profile %q has no public onion address", profileID)
	}
	name, _ := profile.GetScopedZonedAttribute(attr.PublicScope, attr.ProfileZone, constants.Name)

	core.stopCoverSchedulerLocked()
	core.stopExpirySchedulerLocked()
	core.stopEventStreamLocked()
	core.clearActiveProfileLocked()
	core.expiryMu.Lock()
	core.expiring = make(map[expiringMessageKey]int64)
	core.expiryMu.Unlock()
	identity, _, err := loadProtocolIdentity(profile)
	if err != nil {
		return ProfileInfo{}, err
	}
	peerKeys, err := loadPinnedPeerKeys(profile)
	if err != nil {
		return ProfileInfo{}, err
	}
	core.protoMu.Lock()
	core.identity = identity
	core.peerKeys = peerKeys
	core.protoMu.Unlock()
	core.coverMu.Lock()
	core.chaffFiltered = 0
	core.chaffSent = 0
	core.coverMu.Unlock()
	profile.SetScopedZonedAttribute(
		attr.LocalScope,
		attr.ProfileZone,
		constants.PeerAutostart,
		event.True,
	)
	core.activeAddress = address
	core.activePeer = profile
	queue := event.NewQueue()
	bus := core.app.GetEventBus(profileID)
	for _, eventType := range []event.Type{
		event.NewMessageFromPeer,
		event.PeerStateChange,
		event.ContactCreated,
		event.DeleteContact,
		event.UpdateConversationAuthorization,
		event.MessageUpdated,
		event.NewRetValMessageFromPeer,
	} {
		bus.Subscribe(eventType, queue)
	}
	eventContext, cancel := context.WithCancel(context.Background())
	core.eventQueue = queue
	core.eventCancel = cancel
	core.eventWG.Add(1)
	go core.forwardEvents(eventContext, queue, profile, identity)
	conversations, err := profile.FetchConversations()
	if err != nil {
		core.stopEventStreamLocked()
		core.clearActiveProfileLocked()
		return ProfileInfo{}, fmt.Errorf("list contacts for MOIRÉ key exchange: %w", err)
	}
	for _, conversation := range conversations {
		if conversation.Accepted && cwtchtor.IsValidHostname(conversation.Handle) {
			profile.SendScopedZonedGetValToContact(
				conversation.ID,
				attr.PublicScope,
				attr.ProfileZone,
				moireproto.PublicKeyAttribute,
			)
		}
	}
	if err := core.loadExpiringMessages(profile); err != nil {
		core.stopEventStreamLocked()
		core.clearActiveProfileLocked()
		return ProfileInfo{}, fmt.Errorf("load expiring message schedule: %w", err)
	}
	core.coverMu.RLock()
	coverEnabled := core.coverEnabled
	core.coverMu.RUnlock()
	if coverEnabled {
		core.startCoverSchedulerLocked(profile, address)
	}
	core.startExpirySchedulerLocked(profile)
	if progress, _ := core.acn.GetBootstrapStatus(); progress == 100 {
		core.app.ConfigureConnections(profileID, true, true, true)
	}

	if name == "" {
		name = address
	}
	return ProfileInfo{ID: profileID, Address: address, Name: name}, nil
}

func (core *officialCore) ListContacts(ctx context.Context) ([]Contact, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	profile, err := core.activeProfile(ctx)
	if err != nil {
		return nil, err
	}
	conversations, err := profile.FetchConversations()
	if err != nil {
		return nil, err
	}
	core.protoMu.RLock()
	identity := core.identity
	peerKeys := make(map[string]moireproto.PublicKey, len(core.peerKeys))
	for address, key := range core.peerKeys {
		peerKeys[address] = key
	}
	core.protoMu.RUnlock()
	var ownKey moireproto.PublicKey
	if identity != nil {
		ownKey, err = identity.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("read local MOIRÉ public key: %w", err)
		}
	}
	contacts := make([]Contact, 0, len(conversations))
	for _, conversation := range conversations {
		if !cwtchtor.IsValidHostname(conversation.Handle) {
			continue
		}
		state := profile.GetPeerState(conversation.Handle)
		stateName := "Disconnected"
		if int(state) >= 0 && int(state) < len(connections.ConnectionStateName) {
			stateName = connections.ConnectionStateName[state]
		}
		safetyNumber := ""
		if remoteKey, ok := peerKeys[conversation.Handle]; ok && identity != nil {
			safetyNumber, err = moireproto.SafetyNumber(ownKey, remoteKey)
			if err != nil {
				return nil, fmt.Errorf("derive safety number for %s: %w", conversation.Handle, err)
			}
		}
		contacts = append(contacts, Contact{
			ConversationID: conversation.ID,
			Address:        conversation.Handle,
			Accepted:       conversation.Accepted,
			Online:         state == connections.AUTHENTICATED || state == connections.SYNCED,
			State:          stateName,
			SafetyNumber:   safetyNumber,
		})
	}
	return contacts, nil
}

func (core *officialCore) AddContact(ctx context.Context, address string) (int, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	profile, err := core.activeProfile(ctx)
	if err != nil {
		return 0, err
	}
	address = strings.TrimSpace(address)
	if !cwtchtor.IsValidHostname(address) {
		return 0, fmt.Errorf("contact address must be a valid v3 onion address")
	}
	if address == core.activeAddress {
		return 0, fmt.Errorf("cannot add the active profile as a contact")
	}
	conversationID, err := profile.NewContactConversation(address, model.DefaultP2PAccessControl(), true)
	if err != nil {
		return 0, err
	}
	profile.SendScopedZonedGetValToContact(
		conversationID,
		attr.PublicScope,
		attr.ProfileZone,
		moireproto.PublicKeyAttribute,
	)
	return conversationID, nil
}

func (core *officialCore) ApproveContact(ctx context.Context, conversationID int) error {
	core.mu.Lock()
	defer core.mu.Unlock()

	profile, err := core.activeProfile(ctx)
	if err != nil {
		return err
	}
	conversation, err := profile.GetConversationInfo(conversationID)
	if err != nil {
		return err
	}
	if conversation == nil || !cwtchtor.IsValidHostname(conversation.Handle) {
		return fmt.Errorf("conversation %d is not a peer contact", conversationID)
	}
	if conversation.Accepted {
		return fmt.Errorf("contact request is already approved")
	}
	if err := profile.AcceptConversation(conversationID); err != nil {
		return err
	}
	profile.SendScopedZonedGetValToContact(
		conversationID,
		attr.PublicScope,
		attr.ProfileZone,
		moireproto.PublicKeyAttribute,
	)
	return nil
}

func (core *officialCore) ListMessages(ctx context.Context, conversationID int) ([]Message, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	profile, err := core.activeProfile(ctx)
	if err != nil {
		return nil, err
	}
	conversation, err := profile.GetConversationInfo(conversationID)
	if err != nil {
		return nil, err
	}
	if conversation == nil || !conversation.Accepted || !cwtchtor.IsValidHostname(conversation.Handle) {
		return nil, fmt.Errorf("conversation %d is not an approved peer contact", conversationID)
	}
	stored, err := profile.GetMostRecentMessages(conversationID, 0, 0, 100)
	if err != nil {
		return nil, err
	}
	messages := make([]Message, 0, len(stored))
	for index := len(stored) - 1; index >= 0; index-- {
		message := stored[index]
		expiresAt, err := readExpiry(message.Attr)
		if err != nil {
			return nil, fmt.Errorf("read expiry for message %d: %w", message.ID, err)
		}
		if expiresAt > 0 && expiresAt <= time.Now().UnixMilli() {
			if err := profile.DeleteMessage(conversationID, 0, message.ID); err != nil {
				return nil, fmt.Errorf("delete expired message %d: %w", message.ID, err)
			}
			core.removeExpiringMessage(conversationID, message.ID)
			continue
		}
		body := message.Body
		if plaintext, exists := message.Attr[moireproto.PlaintextAttribute]; exists {
			body = plaintext
		} else if moireproto.LooksLikeEnvelope([]byte(message.Body)) {
			core.protoMu.RLock()
			identity := core.identity
			core.protoMu.RUnlock()
			packetType, plaintext, openErr := moireproto.Open(identity, []byte(message.Body))
			if openErr != nil {
				return nil, fmt.Errorf("open stored MOIRÉ message %d: %w", message.ID, openErr)
			}
			if packetType == moireproto.ChaffPacket {
				if err := profile.DeleteMessage(conversationID, 0, message.ID); err != nil {
					return nil, fmt.Errorf("delete stored chaff message %d: %w", message.ID, err)
				}
				core.coverMu.Lock()
				core.chaffFiltered++
				core.coverMu.Unlock()
				continue
			}
			body, expiresAt, openErr = moireproto.DecodeMessagePayload(plaintext, time.Now())
			if openErr != nil {
				clear(plaintext)
				return nil, fmt.Errorf("decode stored MOIRÉ message %d: %w", message.ID, openErr)
			}
			if expiresAt > 0 {
				if expiresAt <= time.Now().UnixMilli() {
					if err := profile.DeleteMessage(conversationID, 0, message.ID); err != nil {
						clear(plaintext)
						return nil, fmt.Errorf("delete expired message %d: %w", message.ID, err)
					}
					core.removeExpiringMessage(conversationID, message.ID)
					clear(plaintext)
					continue
				}
				if err := profile.UpdateMessageAttribute(
					conversationID,
					0,
					message.ID,
					moireproto.ExpirationAttribute,
					strconv.FormatInt(expiresAt, 10),
				); err != nil {
					clear(plaintext)
					return nil, fmt.Errorf("store expiry for message %d: %w", message.ID, err)
				}
				core.registerExpiringMessage(conversationID, message.ID, expiresAt)
			}
			if err := profile.UpdateMessageAttribute(
				conversationID,
				0,
				message.ID,
				moireproto.PlaintextAttribute,
				body,
			); err != nil {
				clear(plaintext)
				return nil, fmt.Errorf("store decrypted message %d: %w", message.ID, err)
			}
			clear(plaintext)
		}
		messages = append(messages, Message{
			ID:        message.ID,
			Body:      body,
			Author:    message.Attr[constants.AttrAuthor],
			Timestamp: message.Attr[constants.AttrSentTimestamp],
			ExpiresAt: expiresAt,
		})
	}
	return messages, nil
}

func (core *officialCore) SendMessage(ctx context.Context, conversationID int, body string) error {
	return core.sendMessage(ctx, conversationID, body, 0)
}

func (core *officialCore) SendEphemeralMessage(
	ctx context.Context,
	conversationID int,
	body string,
	expiresInSeconds int64,
) error {
	if expiresInSeconds != 30 && expiresInSeconds != 300 {
		return fmt.Errorf("message expiry must be 30 or 300 seconds")
	}
	return core.sendMessage(ctx, conversationID, body, expiresInSeconds)
}

func (core *officialCore) sendMessage(
	ctx context.Context,
	conversationID int,
	body string,
	expiresInSeconds int64,
) error {
	core.mu.Lock()
	defer core.mu.Unlock()

	profile, err := core.activeProfile(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(body) == "" {
		return fmt.Errorf("message cannot be empty")
	}
	conversation, err := profile.GetConversationInfo(conversationID)
	if err != nil {
		return err
	}
	if conversation == nil || !conversation.Accepted || !cwtchtor.IsValidHostname(conversation.Handle) {
		return fmt.Errorf("conversation is not an approved peer contact")
	}
	recipientKey, err := core.waitForPeerKey(ctx, profile, conversation.ID, conversation.Handle)
	if err != nil {
		return err
	}
	plaintext, expiresAt, err := moireproto.EncodeMessagePayload(body, expiresInSeconds, time.Now())
	if err != nil {
		return err
	}
	defer clear(plaintext)
	envelope, err := moireproto.SealMessage(recipientKey, plaintext)
	if err != nil {
		return fmt.Errorf("encrypt MOIRÉ message: %w", err)
	}
	messageID, err := profile.SendMessage(conversationID, string(envelope))
	if err != nil {
		return err
	}
	if messageID < 0 {
		return fmt.Errorf("Cwtch did not persist the sent MOIRÉ message")
	}
	if expiresAt > 0 {
		if err := profile.UpdateMessageAttribute(
			conversationID,
			0,
			messageID,
			moireproto.ExpirationAttribute,
			strconv.FormatInt(expiresAt, 10),
		); err != nil {
			return fmt.Errorf("message was sent but its expiry could not be stored: %w", err)
		}
		core.registerExpiringMessage(conversationID, messageID, expiresAt)
	}
	if err := profile.UpdateMessageAttribute(
		conversationID,
		0,
		messageID,
		moireproto.PlaintextAttribute,
		body,
	); err != nil {
		return fmt.Errorf("message was sent but its encrypted local history could not be updated: %w", err)
	}
	return nil
}

func (core *officialCore) Events() <-chan Event {
	core.mu.Lock()
	defer core.mu.Unlock()
	return core.events
}

func (core *officialCore) activeProfile(ctx context.Context) (peer.CwtchPeer, error) {
	if core.app == nil {
		return nil, ErrCoreNotStarted
	}
	if ctx == nil {
		return nil, fmt.Errorf("operation context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if core.activePeer == nil {
		return nil, fmt.Errorf("no Cwtch profile is open")
	}
	return core.activePeer, nil
}

func (core *officialCore) stopEventStreamLocked() {
	if core.eventCancel != nil {
		core.eventCancel()
		core.eventQueue.Shutdown()
		core.eventWG.Wait()
		core.eventCancel = nil
		core.eventQueue = nil
	}
}

func (core *officialCore) clearActiveProfileLocked() {
	core.activeAddress = ""
	core.activePeer = nil
	core.protoMu.Lock()
	core.identity = nil
	core.peerKeys = nil
	core.protoMu.Unlock()
	core.expiryMu.Lock()
	core.expiring = nil
	core.expiryMu.Unlock()
}

func loadProtocolIdentity(profile peer.CwtchPeer) (*moireproto.Identity, moireproto.PublicKey, error) {
	encodedPrivate, exists := profile.GetScopedZonedAttribute(
		attr.LocalScope,
		attr.ProfileZone,
		moireproto.PrivateKeyAttribute,
	)
	var identity *moireproto.Identity
	if exists {
		privateBytes, err := base64.StdEncoding.DecodeString(encodedPrivate)
		if err != nil {
			return nil, moireproto.PublicKey{}, fmt.Errorf("decode encrypted MOIRÉ profile key: %w", err)
		}
		identity, err = moireproto.IdentityFromPrivateBytes(privateBytes)
		clear(privateBytes)
		if err != nil {
			return nil, moireproto.PublicKey{}, fmt.Errorf("load encrypted MOIRÉ profile key: %w", err)
		}
	} else {
		var err error
		identity, err = moireproto.GenerateIdentity()
		if err != nil {
			return nil, moireproto.PublicKey{}, err
		}
		privateBytes, err := identity.PrivateBytes()
		if err != nil {
			return nil, moireproto.PublicKey{}, err
		}
		encodedPrivate = base64.StdEncoding.EncodeToString(privateBytes)
		clear(privateBytes)
		profile.SetScopedZonedAttribute(
			attr.LocalScope,
			attr.ProfileZone,
			moireproto.PrivateKeyAttribute,
			encodedPrivate,
		)
		storedPrivate, ok := profile.GetScopedZonedAttribute(
			attr.LocalScope,
			attr.ProfileZone,
			moireproto.PrivateKeyAttribute,
		)
		if !ok || storedPrivate != encodedPrivate {
			return nil, moireproto.PublicKey{}, fmt.Errorf("persist encrypted MOIRÉ profile key")
		}
	}

	publicKey, err := identity.PublicKey()
	if err != nil {
		return nil, moireproto.PublicKey{}, err
	}
	if err := publishProtocolPublicKey(profile, publicKey); err != nil {
		return nil, moireproto.PublicKey{}, err
	}
	return identity, publicKey, nil
}

func publishProtocolPublicKey(profile peer.CwtchPeer, publicKey moireproto.PublicKey) error {
	encoded, err := publicKey.Marshal()
	if err != nil {
		return err
	}
	value := string(encoded)
	profile.SetScopedZonedAttribute(
		attr.PublicScope,
		attr.ProfileZone,
		moireproto.PublicKeyAttribute,
		value,
	)
	stored, ok := profile.GetScopedZonedAttribute(
		attr.PublicScope,
		attr.ProfileZone,
		moireproto.PublicKeyAttribute,
	)
	if !ok || stored != value {
		return fmt.Errorf("persist MOIRÉ public key")
	}
	return nil
}

func loadPinnedPeerKeys(profile peer.CwtchPeer) (map[string]moireproto.PublicKey, error) {
	conversations, err := profile.FetchConversations()
	if err != nil {
		return nil, fmt.Errorf("list contacts for MOIRÉ key loading: %w", err)
	}
	keys := make(map[string]moireproto.PublicKey)
	for _, conversation := range conversations {
		if !conversation.Accepted || !cwtchtor.IsValidHostname(conversation.Handle) {
			continue
		}
		encoded, exists := profile.GetScopedZonedAttribute(
			attr.LocalScope,
			attr.ProfileZone,
			peerKeyAttribute(conversation.Handle),
		)
		if !exists {
			continue
		}
		publicKey, err := moireproto.ParsePublicKey([]byte(encoded))
		if err != nil {
			return nil, fmt.Errorf("load pinned MOIRÉ key for %s: %w", conversation.Handle, err)
		}
		keys[conversation.Handle] = publicKey
	}
	return keys, nil
}

func peerKeyAttribute(address string) string {
	digest := sha256.Sum256([]byte(address))
	return "moireproto_peer_" + hex.EncodeToString(digest[:16])
}

func (core *officialCore) capturePeerKey(profile peer.CwtchPeer, item event.Event) error {
	if item.Data[event.Scope] != string(attr.PublicScope) ||
		item.Data[event.Path] != string(attr.ProfileZone.ConstructZonedPath(moireproto.PublicKeyAttribute)) ||
		item.Data[event.Exists] != "true" {
		return nil
	}
	address := item.Data[event.RemotePeer]
	conversation, err := profile.FetchConversationInfo(address)
	if err != nil {
		return fmt.Errorf("look up MOIRÉ key contact %s: %w", address, err)
	}
	if conversation == nil || !conversation.Accepted || !cwtchtor.IsValidHostname(address) {
		return nil
	}
	publicKey, err := moireproto.ParsePublicKey([]byte(item.Data[event.Data]))
	if err != nil {
		return fmt.Errorf("decode MOIRÉ public key from %s: %w", address, err)
	}
	encoded, err := publicKey.Marshal()
	if err != nil {
		return err
	}
	attribute := peerKeyAttribute(address)
	pinnedValue, pinned := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, attribute)
	if pinned {
		pinnedKey, err := moireproto.ParsePublicKey([]byte(pinnedValue))
		if err != nil {
			return fmt.Errorf("decode pinned MOIRÉ key for %s: %w", address, err)
		}
		pinnedEncoding, _ := pinnedKey.Marshal()
		if !bytes.Equal(pinnedEncoding, encoded) {
			return fmt.Errorf("MOIRÉ key changed for contact %s; refusing automatic replacement", address)
		}
	} else {
		profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, attribute, string(encoded))
		pinnedValue, pinned = profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, attribute)
		if !pinned || pinnedValue != string(encoded) {
			return fmt.Errorf("persist pinned MOIRÉ key for %s", address)
		}
	}
	core.protoMu.Lock()
	if core.peerKeys == nil {
		core.peerKeys = make(map[string]moireproto.PublicKey)
	}
	core.peerKeys[address] = publicKey
	core.protoMu.Unlock()
	core.signalPeerKeyReady()
	return nil
}

func (core *officialCore) waitForPeerKey(
	ctx context.Context,
	profile peer.CwtchPeer,
	conversationID int,
	address string,
) (moireproto.PublicKey, error) {
	if ctx == nil {
		return moireproto.PublicKey{}, fmt.Errorf("key-exchange context is required")
	}
	core.protoMu.Lock()
	if core.peerKeyReady == nil {
		core.peerKeyReady = make(chan struct{}, 1)
	}
	ready := core.peerKeyReady
	core.protoMu.Unlock()

	getKey := func() (moireproto.PublicKey, bool) {
		core.protoMu.RLock()
		defer core.protoMu.RUnlock()
		key, ok := core.peerKeys[address]
		return key, ok
	}
	if key, ok := getKey(); ok {
		return key, nil
	}

	profile.SendScopedZonedGetValToContact(
		conversationID,
		attr.PublicScope,
		attr.ProfileZone,
		moireproto.PublicKeyAttribute,
	)
	if key, ok := getKey(); ok {
		return key, nil
	}

	timer := time.NewTimer(peerKeyExchangeTimeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return moireproto.PublicKey{}, ctx.Err()
		case <-timer.C:
			return moireproto.PublicKey{}, fmt.Errorf(
				"MOIRÉ key exchange with contact %s did not complete within %s",
				address,
				peerKeyExchangeTimeout,
			)
		case <-ready:
			if key, ok := getKey(); ok {
				return key, nil
			}
		}
	}
}

func (core *officialCore) signalPeerKeyReady() {
	core.protoMu.RLock()
	ready := core.peerKeyReady
	core.protoMu.RUnlock()
	if ready == nil {
		return
	}
	select {
	case ready <- struct{}{}:
	default:
	}
}

func (core *officialCore) processIncomingMessage(
	profile peer.CwtchPeer,
	identity *moireproto.Identity,
	item event.Event,
) (bool, error) {
	body := []byte(item.Data[event.Data])
	if !moireproto.LooksLikeEnvelope(body) {
		return false, nil
	}
	conversationID, err := strconv.Atoi(item.Data[event.ConversationID])
	if err != nil || conversationID <= 0 {
		return true, fmt.Errorf("MOIRÉ envelope has an invalid conversation ID")
	}
	messageID, err := strconv.Atoi(item.Data[event.Index])
	if err != nil || messageID <= 0 {
		return true, fmt.Errorf("MOIRÉ envelope has an invalid message ID")
	}
	packetType, plaintext, err := moireproto.Open(identity, body)
	if err != nil {
		return true, fmt.Errorf("decrypt incoming MOIRÉ envelope: %w", err)
	}
	defer clear(plaintext)
	if packetType == moireproto.ChaffPacket {
		if err := profile.DeleteMessage(conversationID, 0, messageID); err != nil {
			return true, fmt.Errorf("delete incoming chaff message: %w", err)
		}
		core.coverMu.Lock()
		core.chaffFiltered++
		core.coverMu.Unlock()
		core.emitCoverStats()
		return true, nil
	}
	messageBody, expiresAt, err := moireproto.DecodeMessagePayload(plaintext, time.Now())
	if err != nil {
		return true, fmt.Errorf("decode incoming MOIRÉ message: %w", err)
	}
	if expiresAt > 0 {
		if expiresAt <= time.Now().UnixMilli() {
			if err := profile.DeleteMessage(conversationID, 0, messageID); err != nil {
				return true, fmt.Errorf("delete expired incoming message: %w", err)
			}
			core.removeExpiringMessage(conversationID, messageID)
			return true, nil
		}
		if err := profile.UpdateMessageAttribute(
			conversationID,
			0,
			messageID,
			moireproto.ExpirationAttribute,
			strconv.FormatInt(expiresAt, 10),
		); err != nil {
			return true, fmt.Errorf("persist incoming message expiry: %w", err)
		}
		core.registerExpiringMessage(conversationID, messageID, expiresAt)
	}
	if err := profile.UpdateMessageAttribute(
		conversationID,
		0,
		messageID,
		moireproto.PlaintextAttribute,
		messageBody,
	); err != nil {
		return true, fmt.Errorf("persist decrypted incoming message: %w", err)
	}
	return false, nil
}

func (core *officialCore) forwardEvents(
	ctx context.Context,
	queue event.Queue,
	profile peer.CwtchPeer,
	identity *moireproto.Identity,
) {
	defer core.eventWG.Done()
	defer queue.Shutdown()

	for {
		select {
		case <-ctx.Done():
			return
		case item, ok := <-queue.OutChan():
			if !ok {
				return
			}
			if item.EventType == event.NewRetValMessageFromPeer {
				if err := core.capturePeerKey(profile, item); err != nil {
					core.forwardProtocolError(ctx, item.Data[event.RemotePeer], err)
				} else {
					core.notifyContacts()
				}
				continue
			}
			if item.EventType == event.NewMessageFromPeer {
				filtered, err := core.processIncomingMessage(profile, identity, item)
				if err != nil {
					core.forwardProtocolError(ctx, item.Data[event.RemotePeer], err)
				}
				if filtered {
					continue
				}
			}
			notification, forward := eventToNotification(item)
			if !forward {
				continue
			}
			select {
			case core.events <- notification:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (core *officialCore) forwardProtocolError(ctx context.Context, peerAddress string, err error) {
	notification := Event{
		Type:  "protocol_error",
		Peer:  peerAddress,
		Error: err.Error(),
	}
	select {
	case core.events <- notification:
	case <-ctx.Done():
	}
}

func (core *officialCore) SetCoverTraffic(ctx context.Context, enabled bool) error {
	if ctx == nil {
		return fmt.Errorf("cover traffic context is required")
	}
	core.mu.Lock()
	if core.app == nil {
		core.mu.Unlock()
		return ErrCoreNotStarted
	}
	if err := ctx.Err(); err != nil {
		core.mu.Unlock()
		return err
	}
	core.coverMu.Lock()
	core.coverEnabled = enabled
	core.coverMu.Unlock()
	if enabled && core.activePeer != nil {
		core.startCoverSchedulerLocked(core.activePeer, core.activeAddress)
	} else if !enabled {
		core.stopCoverSchedulerLocked()
	}
	core.mu.Unlock()
	core.emitCoverStats()
	return nil
}

func (core *officialCore) startCoverSchedulerLocked(profile peer.CwtchPeer, address string) {
	if core.coverCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	core.coverCancel = cancel
	core.coverDone = done
	go func() {
		defer close(done)
		core.runCoverScheduler(ctx, profile, address)
	}()
}

func (core *officialCore) stopCoverSchedulerLocked() {
	if core.coverCancel == nil {
		return
	}
	core.coverCancel()
	done := core.coverDone
	core.coverCancel = nil
	core.coverDone = nil
	<-done
}

func (core *officialCore) startExpirySchedulerLocked(profile peer.CwtchPeer) {
	if core.expiryCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	core.expiryCancel = cancel
	core.expiryDone = done
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			if err := core.expireDueMessages(profile); err != nil {
				core.forwardProtocolError(ctx, "", fmt.Errorf("expire messages: %w", err))
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (core *officialCore) stopExpirySchedulerLocked() {
	if core.expiryCancel == nil {
		return
	}
	core.expiryCancel()
	done := core.expiryDone
	core.expiryCancel = nil
	core.expiryDone = nil
	<-done
}

type expiringMessageKey struct {
	conversationID int
	messageID      int
}

func (core *officialCore) loadExpiringMessages(profile peer.CwtchPeer) error {
	conversations, err := profile.FetchConversations()
	if err != nil {
		return fmt.Errorf("list conversations: %w", err)
	}
	for _, conversation := range conversations {
		if !conversation.Accepted || !cwtchtor.IsValidHostname(conversation.Handle) {
			continue
		}
		offset := 0
		for {
			messages, err := profile.GetMostRecentMessages(conversation.ID, 0, offset, 100)
			if err != nil {
				return fmt.Errorf("list conversation %d messages: %w", conversation.ID, err)
			}
			for _, message := range messages {
				expiresAt, err := readExpiry(message.Attr)
				if err != nil {
					return fmt.Errorf("read message %d expiry: %w", message.ID, err)
				}
				if expiresAt > 0 {
					core.registerExpiringMessage(conversation.ID, message.ID, expiresAt)
				}
			}
			if len(messages) < 100 {
				break
			}
			offset += len(messages)
		}
	}
	return nil
}

func (core *officialCore) expireDueMessages(profile peer.CwtchPeer) error {
	now := time.Now().UnixMilli()
	core.expiryMu.Lock()
	due := make(map[expiringMessageKey]int64)
	for key, expiresAt := range core.expiring {
		if expiresAt <= now {
			due[key] = expiresAt
		}
	}
	core.expiryMu.Unlock()

	for key, expiresAt := range due {
		if err := profile.DeleteMessage(key.conversationID, 0, key.messageID); err != nil {
			return fmt.Errorf("delete expired message %d: %w", key.messageID, err)
		}
		core.expiryMu.Lock()
		if core.expiring[key] == expiresAt {
			delete(core.expiring, key)
		}
		core.expiryMu.Unlock()
		core.notifyMessageUpdate(key.conversationID)
	}
	return nil
}

func (core *officialCore) registerExpiringMessage(conversationID, messageID int, expiresAt int64) {
	core.expiryMu.Lock()
	if core.expiring == nil {
		core.expiring = make(map[expiringMessageKey]int64)
	}
	core.expiring[expiringMessageKey{conversationID: conversationID, messageID: messageID}] = expiresAt
	core.expiryMu.Unlock()
}

func (core *officialCore) removeExpiringMessage(conversationID, messageID int) {
	core.expiryMu.Lock()
	delete(core.expiring, expiringMessageKey{conversationID: conversationID, messageID: messageID})
	core.expiryMu.Unlock()
}

func readExpiry(attributes map[string]string) (int64, error) {
	value := attributes[moireproto.ExpirationAttribute]
	if value == "" {
		return 0, nil
	}
	expiresAt, err := strconv.ParseInt(value, 10, 64)
	if err != nil || expiresAt <= 0 {
		return 0, fmt.Errorf("invalid expiry timestamp %q", value)
	}
	return expiresAt, nil
}

func (core *officialCore) notifyMessageUpdate(conversationID int) {
	select {
	case core.events <- Event{Type: "message", ConversationID: conversationID}:
	default:
	}
}

func (core *officialCore) notifyContacts() {
	select {
	case core.events <- Event{Type: "contacts"}:
	default:
	}
}

func (core *officialCore) runCoverScheduler(ctx context.Context, profile peer.CwtchPeer, address string) {
	for {
		jitter, err := rand.Int(rand.Reader, big.NewInt(5001))
		if err != nil {
			core.forwardProtocolError(ctx, "", fmt.Errorf("generate cover traffic jitter: %w", err))
			return
		}
		timer := time.NewTimer(5*time.Second + time.Duration(jitter.Int64())*time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if err := core.sendCoverPackets(ctx, profile, address); err != nil {
			core.forwardProtocolError(ctx, "", err)
		}
	}
}

func (core *officialCore) sendCoverPackets(ctx context.Context, profile peer.CwtchPeer, address string) error {
	conversations, err := profile.FetchConversations()
	if err != nil {
		return fmt.Errorf("list peers for cover traffic: %w", err)
	}
	for _, conversation := range conversations {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !conversation.Accepted || !cwtchtor.IsValidHostname(conversation.Handle) {
			continue
		}
		state := profile.GetPeerState(conversation.Handle)
		if state != connections.AUTHENTICATED && state != connections.SYNCED {
			continue
		}
		hasPending, err := hasUnacknowledgedMessage(profile, conversation.ID, address)
		if err != nil {
			return fmt.Errorf("check pending messages for %s: %w", conversation.Handle, err)
		}
		if hasPending {
			continue
		}
		core.protoMu.RLock()
		recipientKey, hasKey := core.peerKeys[conversation.Handle]
		core.protoMu.RUnlock()
		if !hasKey {
			continue
		}
		packet, err := moireproto.SealChaff(recipientKey)
		if err != nil {
			return fmt.Errorf("encrypt cover packet for %s: %w", conversation.Handle, err)
		}
		messageID, err := profile.SendMessage(conversation.ID, string(packet))
		if err != nil {
			return fmt.Errorf("send cover packet to %s: %w", conversation.Handle, err)
		}
		if messageID < 0 {
			return fmt.Errorf("Cwtch did not persist cover packet for %s", conversation.Handle)
		}
		if err := profile.DeleteMessage(conversation.ID, 0, messageID); err != nil {
			return fmt.Errorf("remove local cover packet for %s: %w", conversation.Handle, err)
		}
		core.coverMu.Lock()
		core.chaffSent++
		core.coverMu.Unlock()
		core.emitCoverStats()
	}
	return nil
}

func hasUnacknowledgedMessage(profile peer.CwtchPeer, conversationID int, address string) (bool, error) {
	messages, err := profile.GetMostRecentMessages(conversationID, 0, 0, 100)
	if err != nil {
		return false, err
	}
	for _, message := range messages {
		if message.Attr[constants.AttrAuthor] == address &&
			message.Attr[constants.AttrAck] != event.True {
			return true, nil
		}
	}
	return false, nil
}

func (core *officialCore) emitCoverStats() {
	core.coverMu.RLock()
	notification := Event{
		Type:          "cover_stats",
		CoverEnabled:  core.coverEnabled,
		ChaffSent:     core.chaffSent,
		ChaffFiltered: core.chaffFiltered,
	}
	core.coverMu.RUnlock()
	select {
	case core.events <- notification:
	default:
	}
}

func eventToNotification(item event.Event) (Event, bool) {
	conversationID, _ := strconv.Atoi(item.Data[event.ConversationID])
	switch item.EventType {
	case event.PeerStateChange:
		return Event{
			Type:  "peer_state",
			Peer:  item.Data[event.RemotePeer],
			State: item.Data[event.ConnectionState],
		}, true
	case event.NewMessageFromPeer:
		return Event{
			Type:           "message",
			ConversationID: conversationID,
			Peer:           item.Data[event.RemotePeer],
		}, true
	case event.ContactCreated, event.DeleteContact, event.UpdateConversationAuthorization:
		return Event{Type: "contacts"}, true
	case event.MessageUpdated:
		return Event{Type: "message", ConversationID: conversationID}, true
	default:
		return Event{}, false
	}
}

func (core *officialCore) CreateProfile(ctx context.Context, name, password string) (string, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	if password == cwtchapp.DefactoPasswordForUnencryptedProfiles {
		return "", fmt.Errorf("Cwtch default profile password cannot be used for an encrypted profile")
	}
	if core.app == nil {
		return "", ErrCoreNotStarted
	}
	if ctx == nil {
		return "", fmt.Errorf("create-profile context is required")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	profileID := core.app.CreateProfile(name, password, true)
	if profileID == "" {
		return "", fmt.Errorf("Cwtch could not create the encrypted profile")
	}
	return profileID, nil
}

func (core *officialCore) LoadProfiles(ctx context.Context, password string) ([]string, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	if core.app == nil {
		return nil, ErrCoreNotStarted
	}
	if ctx == nil {
		return nil, fmt.Errorf("load-profiles context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(core.root, "profiles"))
	if err != nil {
		return nil, fmt.Errorf("read Cwtch profiles directory: %w", err)
	}
	directoryCount := 0
	for _, entry := range entries {
		if entry.IsDir() {
			directoryCount++
		}
	}

	alreadyLoaded := len(core.app.ListAllProfiles())
	core.app.LoadProfiles(password)
	profiles := core.app.ListAllProfiles()
	sort.Strings(profiles)
	if directoryCount > len(profiles) && len(profiles) == alreadyLoaded {
		return nil, fmt.Errorf("no profile could be unlocked; verify the password and profile data")
	}
	return profiles, nil
}

func (core *officialCore) ListProfiles(ctx context.Context) ([]string, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	if core.app == nil {
		return nil, ErrCoreNotStarted
	}
	if ctx == nil {
		return nil, fmt.Errorf("list-profiles context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	profiles := core.app.ListAllProfiles()
	sort.Strings(profiles)
	return profiles, nil
}

func (core *officialCore) Stop(ctx context.Context) error {
	core.mu.Lock()
	defer core.mu.Unlock()

	if ctx == nil {
		return fmt.Errorf("stop context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	core.stopCoverSchedulerLocked()
	core.stopExpirySchedulerLocked()
	core.stopEventStreamLocked()
	core.expiryMu.Lock()
	core.expiring = nil
	core.expiryMu.Unlock()
	if core.app != nil {
		core.app.Shutdown()
		core.app = nil
	}
	if core.acn != nil {
		core.acn.Close()
		core.acn = nil
	}
	core.root = ""
	core.lock.Release()
	core.lock = nil
	core.activeAddress = ""
	core.activePeer = nil
	core.protoMu.Lock()
	core.identity = nil
	core.peerKeys = nil
	core.peerKeyReady = nil
	core.protoMu.Unlock()
	if core.events != nil {
		close(core.events)
		core.events = nil
	}
	return nil
}

func (core *officialCore) SetPanicPassword(ctx context.Context, password string) error {
	core.mu.Lock()
	defer core.mu.Unlock()

	if core.app == nil {
		return ErrCoreNotStarted
	}
	if ctx == nil {
		return fmt.Errorf("panic-password context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if core.activePeer == nil {
		return fmt.Errorf("open a profile before configuring panic mode")
	}
	for _, profileID := range core.app.ListAllProfiles() {
		profile := core.app.GetPeer(profileID)
		if profile != nil && profile.CheckPassword(password) {
			return fmt.Errorf("panic password must differ from every loaded profile password")
		}
	}
	return privacy.SetPanicPassword(core.root, password)
}

func (core *officialCore) MatchesPanicPassword(ctx context.Context, password string) (bool, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	if core.app == nil {
		return false, ErrCoreNotStarted
	}
	if ctx == nil {
		return false, fmt.Errorf("panic-password context is required")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return privacy.MatchesPanicPassword(core.root, password)
}

func (core *officialCore) NukeData(ctx context.Context) error {
	core.mu.Lock()
	defer core.mu.Unlock()

	if core.app == nil {
		return ErrCoreNotStarted
	}
	if ctx == nil {
		return fmt.Errorf("nuke context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root := core.root
	core.stopCoverSchedulerLocked()
	core.stopExpirySchedulerLocked()
	core.stopEventStreamLocked()
	core.expiryMu.Lock()
	core.expiring = nil
	core.expiryMu.Unlock()
	core.app.Shutdown()
	core.app = nil
	if core.acn != nil {
		core.acn.Close()
		core.acn = nil
	}
	core.activeAddress = ""
	core.activePeer = nil
	core.protoMu.Lock()
	core.identity = nil
	core.peerKeys = nil
	core.peerKeyReady = nil
	core.protoMu.Unlock()
	// Windows refuses to delete a locked file, and the directory is about to
	// disappear anyway.
	core.lock.Release()
	core.lock = nil
	if err := privacy.NukeDataDirectory(root); err != nil {
		return err
	}
	return nil
}

func reserveLoopbackPorts() (int, int, error) {
	listeners := make([]net.Listener, 0, 2)
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()

	ports := make([]int, 0, 2)
	for len(ports) < 2 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, 0, fmt.Errorf("reserve local Tor port: %w", err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		if len(ports) > 0 && ports[0] == port {
			_ = listener.Close()
			continue
		}
		listeners = append(listeners, listener)
		ports = append(ports, port)
	}
	return ports[0], ports[1], nil
}
