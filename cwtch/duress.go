package cwtch

// Duress (decoy) password.
//
// Entering the duress password at unlock silently destroys the real data —
// exactly what Nuke Mode erases: every profile, sub-profile, key, Key Mesh
// session, history and verifier — and builds a decoy profile in its place,
// unlocked by the duress password itself. Nothing is asked and nothing
// different is shown: the bridge answers exactly as for a normal unlock.
//
// The decoy is built with the same code paths as a real profile: a root
// profile holding the encrypted vault, one Cwtch sub-profile (own ed25519 key
// and onion address) per harmless contact, a pinned hybrid peer key, a Key
// Mesh session established and exercised through a real (in-memory)
// handshake, and a short history whose envelopes really went through the
// ratchet. The simulated peer's keys never leave RAM and are dropped.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	cwtchapp "cwtch.im/cwtch/app"
	"cwtch.im/cwtch/event"
	"cwtch.im/cwtch/model"
	"cwtch.im/cwtch/model/attr"
	"cwtch.im/cwtch/model/constants"
	"cwtch.im/cwtch/peer"
	"cwtch.im/cwtch/settings"
	cwtchtor "git.openprivacy.ca/openprivacy/connectivity/tor"
	"moire/internal/moireproto"
	"moire/privacy"
)

// SetDuressPassword configures the duress password and the decoy profile.
func (core *officialCore) SetDuressPassword(ctx context.Context, password string, decoy privacy.DecoySettings) error {
	core.mu.Lock()
	defer core.mu.Unlock()

	if core.app == nil {
		return ErrCoreNotStarted
	}
	if ctx == nil {
		return fmt.Errorf("duress-password context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if core.activePeer == nil {
		return fmt.Errorf("open a profile before configuring the duress password")
	}
	for _, profileID := range core.app.ListAllProfiles() {
		profile := core.app.GetPeer(profileID)
		if profile != nil && profile.CheckPassword(password) {
			return fmt.Errorf("duress password must differ from every loaded profile password")
		}
	}
	panicMatch, err := privacy.MatchesPanicPassword(core.root, password)
	if err != nil {
		return err
	}
	if panicMatch {
		return fmt.Errorf("duress password must differ from the panic password")
	}
	return privacy.SetDuressPassword(core.root, password, decoy)
}

// TriggerDuressIfMatches checks password against the duress verifier. On a
// match it destroys the real data, builds the decoy and returns the loaded
// root profiles exactly like LoadProfiles. The full key derivation runs on
// every unlock, so a normal unlock takes the same time whether or not a
// duress password is configured.
func (core *officialCore) TriggerDuressIfMatches(ctx context.Context, password string) ([]string, bool, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	if core.app == nil {
		return nil, false, ErrCoreNotStarted
	}
	if ctx == nil {
		return nil, false, fmt.Errorf("load-profiles context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	decoy, matched, err := privacy.MatchDuressPassword(core.root, password)
	if err != nil || !matched {
		// A damaged guard must never lock the user out of a real profile:
		// it simply means no duress password.
		return nil, false, nil
	}

	// 1. Stop everything holding real keys, then erase them. Tor keeps
	// running (it holds no MOIRÉ secret), so the unlock is not delayed by a
	// visible Tor restart.
	core.closeMeshLocked()
	core.app.Shutdown()
	core.app = nil
	core.passwords = nil
	core.removeAllExpiring()
	releaseMemory()
	if err := privacy.EraseForDuress(core.root); err != nil {
		// Never surface this: an error would reveal the duress path. A second
		// pass catches files that were still being closed.
		_ = privacy.EraseForDuress(core.root)
	}
	releaseMemory()

	// 2. A fresh installation over the same Tor.
	if err := core.restartAppLocked(); err != nil {
		return nil, true, err
	}
	if _, err := core.buildDecoyLocked(password, decoy); err != nil {
		return nil, true, err
	}
	releaseMemory()
	return core.rootProfilesLocked(), true, nil
}

func (core *officialCore) removeAllExpiring() {
	core.expiryMu.Lock()
	core.expiring = nil
	core.expiryMu.Unlock()
}

// restartAppLocked recreates an empty data layout and Cwtch application on
// the running ACN. Caller holds core.mu.
func (core *officialCore) restartAppLocked() error {
	for _, directory := range []string{"profiles", "databases"} {
		if err := os.MkdirAll(filepath.Join(core.root, directory), 0700); err != nil {
			return fmt.Errorf("create %s directory: %w", directory, err)
		}
	}
	if err := privacy.ResetAccessGuard(core.root); err != nil {
		return err
	}
	globalSettings, err := settings.InitGlobalSettingsFile(core.root, cwtchapp.DefactoPasswordForUnencryptedProfiles)
	if err != nil {
		return fmt.Errorf("initialize Cwtch global settings: %w", err)
	}
	core.app = cwtchapp.NewApp(core.acn, core.root, globalSettings)
	return nil
}

type decoyLine struct {
	outgoing bool
	text     string
}

// decoyConversations are bland, everyday exchanges. Each contact gets one.
var decoyConversations = [][]decoyLine{
	{
		{false, "Did you get home ok?"},
		{true, "Yes, thanks! Traffic was fine."},
		{false, "Good. Don't forget Sunday lunch"},
		{true, "I won't. Should I bring something?"},
		{false, "Just dessert if you have time"},
		{true, "Ok, see you Sunday"},
	},
	{
		{true, "Hey, are we still on for Thursday?"},
		{false, "Yes, 7pm works for me"},
		{true, "Great. Same place as last time?"},
		{false, "Sure. I'll book a table"},
		{true, "Thanks!"},
	},
	{
		{false, "Can you send me the photos from the weekend?"},
		{true, "Sure, I'll do it tonight"},
		{false, "Thanks :)"},
	},
}

// buildDecoyLocked creates the decoy root profile and its contacts. Caller
// holds core.mu.
func (core *officialCore) buildDecoyLocked(password string, decoy privacy.DecoySettings) (string, error) {
	rootID := core.app.CreateProfile(decoy.ProfileName, password, false)
	if rootID == "" {
		return "", fmt.Errorf("Cwtch could not create the encrypted profile")
	}
	root := core.app.GetPeer(rootID)
	if root == nil {
		return "", fmt.Errorf("Cwtch did not register the encrypted profile")
	}
	keepRootOffline(root)
	core.app.DeactivatePeerEngine(rootID)
	core.rememberPassword(rootID, password)

	contactVault := newVault()
	offset, err := randomIndex(len(decoyConversations))
	if err != nil {
		return "", err
	}
	for index, label := range decoy.Contacts {
		script := decoyConversations[(offset+index)%len(decoyConversations)]
		contact, err := core.buildDecoyContactLocked(rootID, password, label, script)
		if err != nil {
			return "", err
		}
		contactVault.add(contact)
	}
	if err := saveVault(root, contactVault); err != nil {
		return "", err
	}
	return rootID, nil
}

func (core *officialCore) buildDecoyContactLocked(rootID, password, label string, script []decoyLine) (vaultContact, error) {
	// Created without autostart: Cwtch must not start this profile's engine
	// (asynchronously, on the ACN "online" event of the fresh application)
	// while the history is written, so nothing reaches the network.
	onion, directory, err := core.createSubProfileWithAutostartLocked(rootID, password, false)
	if err != nil {
		return vaultContact{}, err
	}
	profile := core.app.GetPeer(onion)
	core.app.DeactivatePeerEngine(onion)

	peerOnion, err := randomOnionAddress()
	if err != nil {
		return vaultContact{}, err
	}
	conversationID, err := profile.NewContactConversation(peerOnion, model.DefaultP2PAccessControl(), true)
	if err != nil {
		return vaultContact{}, fmt.Errorf("add contact: %w", err)
	}
	identity, publicKey, err := loadProtocolIdentity(profile)
	if err != nil {
		return vaultContact{}, err
	}
	defer identity.Destroy()
	peerIdentity, err := moireproto.GenerateIdentity()
	if err != nil {
		return vaultContact{}, err
	}
	defer peerIdentity.Destroy()
	peerKey, err := peerIdentity.PublicKey()
	if err != nil {
		return vaultContact{}, err
	}

	// The invitation handshake, as both sides would run it.
	token := make([]byte, moireproto.InvitationTokenSize)
	defer clear(token)
	if _, err := rand.Read(token); err != nil {
		return vaultContact{}, err
	}
	hello, err := moireproto.EncodeHello(token, publicKey)
	if err != nil {
		return vaultContact{}, err
	}
	if err := sendLocalTransient(profile, conversationID, hello); err != nil {
		return vaultContact{}, err
	}
	ack, err := moireproto.EncodeHelloAck(peerKey)
	if err != nil {
		return vaultContact{}, err
	}
	if err := storeLocalTransient(profile, peerOnion, ack); err != nil {
		return vaultContact{}, err
	}
	if err := pinPeerKey(profile, peerKey); err != nil {
		return vaultContact{}, err
	}
	secret, err := moireproto.BootstrapSecret(token, onion, peerOnion, publicKey, peerKey)
	if err != nil {
		return vaultContact{}, err
	}
	mine, err := moireproto.NewInitiatorSession(secret, identity, peerKey)
	if err != nil {
		clear(secret)
		return vaultContact{}, err
	}
	defer mine.Destroy()
	theirs, err := moireproto.NewResponderSession(secret, peerIdentity)
	clear(secret)
	if err != nil {
		return vaultContact{}, err
	}
	defer theirs.Destroy()

	exchange := func(from, to *moireproto.Session, packetType moireproto.PacketType, payload []byte) ([]byte, error) {
		envelope, err := from.Seal(packetType, payload)
		if err != nil {
			return nil, err
		}
		if _, opened, err := to.Open(envelope); err != nil {
			return nil, err
		} else {
			clear(opened)
		}
		return envelope, nil
	}
	confirmation, err := exchange(mine, theirs, moireproto.ControlPacket, []byte(controlReady))
	if err != nil {
		return vaultContact{}, err
	}
	if err := sendLocalTransient(profile, conversationID, string(confirmation)); err != nil {
		return vaultContact{}, err
	}
	reply, err := exchange(theirs, mine, moireproto.ControlPacket, []byte(controlReady))
	if err != nil {
		return vaultContact{}, err
	}
	if err := storeLocalTransient(profile, peerOnion, string(reply)); err != nil {
		return vaultContact{}, err
	}

	// History spread over the last days, oldest first.
	start, err := randomIndex(4)
	if err != nil {
		return vaultContact{}, err
	}
	sentAt := time.Now().Add(-time.Duration(start+2) * 24 * time.Hour)
	lastActivity := sentAt
	for _, line := range script {
		gap, err := randomIndex(170)
		if err != nil {
			return vaultContact{}, err
		}
		sentAt = sentAt.Add(time.Duration(gap+1) * time.Minute)
		payload, _, err := moireproto.EncodeMessagePayload(line.text, 0, sentAt)
		if err != nil {
			return vaultContact{}, err
		}
		from, to := theirs, mine
		if line.outgoing {
			from, to = mine, theirs
		}
		envelope, err := exchange(from, to, moireproto.MessagePacket, payload)
		clear(payload)
		if err != nil {
			return vaultContact{}, err
		}
		var messageID int
		if line.outgoing {
			messageID, err = profile.SendMessage(conversationID, wrapForCwtch(string(envelope)))
			if err == nil && messageID >= 0 {
				err = profile.UpdateMessageAttribute(conversationID, 0, messageID, constants.AttrAck, event.True)
			}
			if err == nil {
				err = profile.UpdateMessageAttribute(conversationID, 0, messageID, constants.AttrSentTimestamp, sentAt.Format(time.RFC3339Nano))
			}
		} else {
			messageID, err = profile.StoreMessage(peerOnion, wrapForCwtch(string(envelope)), sentAt)
			lastActivity = sentAt
		}
		if err == nil {
			err = profile.UpdateMessageAttribute(conversationID, 0, messageID, moireproto.PlaintextAttribute, line.text)
		}
		if err != nil {
			return vaultContact{}, fmt.Errorf("write history: %w", err)
		}
	}
	_ = profile.SetConversationAttribute(conversationID,
		attr.LocalScope.ConstructScopedZonedPath(attr.ProfileZone.ConstructZonedPath(constants.AttrLastActivityTime)),
		lastActivity.Format(time.RFC3339Nano))

	store := sessionStore{profile: profile, onion: onion}
	if directory != "" {
		store.directory = filepath.Join(core.root, "profiles", directory)
	}
	if err := store.save(mine); err != nil {
		return vaultContact{}, err
	}
	return vaultContact{
		Label:          strings.TrimSpace(label),
		SubProfile:     onion,
		Directory:      directory,
		Role:           roleInvitee,
		State:          stateActive,
		Peer:           peerOnion,
		ConversationID: conversationID,
		Confirmed:      true,
	}, nil
}

// sendLocalTransient stores and removes an outgoing protocol message, as
// sendTransientLocked does for a real one (the engine is not running).
func sendLocalTransient(profile peer.CwtchPeer, conversationID int, body string) error {
	messageID, err := profile.SendMessage(conversationID, wrapForCwtch(body))
	if err != nil {
		return err
	}
	if messageID >= 0 {
		return profile.DeleteMessage(conversationID, 0, messageID)
	}
	return nil
}

// storeLocalTransient stores and removes an incoming protocol message, as
// the incoming handler does for a real one.
func storeLocalTransient(profile peer.CwtchPeer, from, body string) error {
	messageID, err := profile.StoreMessage(from, wrapForCwtch(body), time.Now())
	if err != nil {
		return err
	}
	info, err := profile.FetchConversationInfo(from)
	if err != nil {
		return err
	}
	return profile.DeleteMessage(info.ID, 0, messageID)
}

func randomOnionAddress() (string, error) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate contact address: %w", err)
	}
	return cwtchtor.GetTorV3Hostname(public), nil
}

func randomIndex(limit int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}
