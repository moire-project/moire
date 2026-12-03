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
//
// Instant switch: the decoy is built when the duress password is configured,
// not when it is used. Its profile directories are encrypted with the duress
// password (indistinguishable from any other profile directory) and unloaded
// at once; their names are sealed in the access guard, which only the duress
// password opens. At a duress unlock the real data is renamed into a hidden
// quarantine (no copy, so the time does not depend on its size), a fresh Cwtch
// application loads the pre-built decoy, and the unlock answers; the
// quarantine is then overwritten and deleted in the background (Stop and Nuke
// wait for it, and a quarantine left by a power loss is destroyed at the next
// start-up).

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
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
	if len(password) < 12 {
		return fmt.Errorf("duress password must contain at least 12 bytes")
	}
	decoy.Directories = nil
	settings, err := decoy.Normalize()
	if err != nil {
		return err
	}
	realRoot := core.activePeer

	// Pre-build the decoy now, so a duress unlock only has to switch to it.
	built, err := core.buildDecoyLocked(password, settings)
	// Never keep the decoy loaded in the real session: it would show up as
	// a profile and its sub-profiles could go online.
	for _, onion := range built.onions {
		if core.app.GetPeer(onion) != nil {
			core.app.ShutdownPeer(onion)
		}
		delete(core.passwords, onion)
	}
	discard := func() {
		for _, directory := range built.directories {
			_ = privacy.EraseProfileDirectory(core.root, directory)
		}
	}
	if err != nil {
		discard()
		return fmt.Errorf("prepare the decoy profile: %w", err)
	}
	settings.Directories = built.directories
	if err := privacy.SetDuressPassword(core.root, password, settings); err != nil {
		discard()
		return err
	}
	// The previous decoy, if any, is replaced. Its directory names are kept
	// in the real root profile (SQLCipher-encrypted), never in the clear.
	if previous, ok := realRoot.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, decoyDirectoriesAttribute); ok && previous != "" {
		for _, directory := range strings.Split(previous, ",") {
			if directory != "" && !slices.Contains(built.directories, directory) {
				_ = privacy.EraseProfileDirectory(core.root, directory)
			}
		}
	}
	realRoot.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, decoyDirectoriesAttribute,
		strings.Join(built.directories, ","))
	return nil
}

// saveHistoryPath is Cwtch's per-conversation history policy attribute.
var saveHistoryPath = attr.LocalScope.ConstructScopedZonedPath(attr.ProfileZone.ConstructZonedPath(event.SaveHistoryKey))

// restoreDecoyHistoryPolicyLocked gives every loaded conversation Cwtch's
// default history policy again, once the decoy is the active installation,
// so from then on it behaves exactly like a real profile. Caller holds
// core.mu.
func (core *officialCore) restoreDecoyHistoryPolicyLocked() {
	for _, onion := range core.app.ListAllProfiles() {
		profile := core.app.GetPeer(onion)
		if profile == nil {
			continue
		}
		conversations, err := profile.FetchConversations()
		if err != nil {
			continue
		}
		for _, conversation := range conversations {
			if conversation.Attributes[saveHistoryPath.ToString()] == event.SaveHistoryConfirmed {
				_ = profile.SetConversationAttribute(conversation.ID, saveHistoryPath, event.DeleteHistoryDefault)
			}
		}
	}
}

// decoyDirectoriesAttribute (real root profile, SQLCipher-encrypted) lists
// the pre-built decoy's directories, so configuring a new duress password
// can erase the previous decoy.
const decoyDirectoriesAttribute = "moire_decoy_directories_v1"

// prebuiltDecoyReady reports whether every pre-built decoy directory exists.
func (core *officialCore) prebuiltDecoyReady(decoy privacy.DecoySettings) bool {
	if len(decoy.Directories) == 0 {
		return false
	}
	for _, directory := range decoy.Directories {
		info, err := os.Lstat(filepath.Join(core.root, "profiles", directory))
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

// waitForWipes blocks until background quarantine wipes have finished.
func (core *officialCore) waitForWipes() { core.wipes.Wait() }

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
	if core.prebuiltDecoyReady(decoy) {
		if roots, err := core.switchToPrebuiltDecoyLocked(password, decoy); err == nil {
			return roots, true, nil
		}
		// Whatever failed, the real data is already out of reach: finish
		// with the build-at-unlock path below over an empty installation.
		if core.app != nil {
			core.app.Shutdown()
			core.app = nil
		}
		core.passwords = nil
	}

	// 1. Stop everything holding real keys, then erase them. Tor keeps
	// running (it holds no MOIRÉ secret), so the unlock is not delayed by a
	// visible Tor restart.
	core.closeMeshLocked()
	if core.app != nil {
		core.app.Shutdown()
		core.app = nil
	}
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
	core.restoreDecoyHistoryPolicyLocked()
	releaseMemory()
	return core.rootProfilesLocked(), true, nil
}

// switchToPrebuiltDecoyLocked replaces the real data with the decoy built
// when the duress password was configured. Caller holds core.mu.
func (core *officialCore) switchToPrebuiltDecoyLocked(password string, decoy privacy.DecoySettings) ([]string, error) {
	// 1. Every real key leaves RAM: sessions, sub-profiles, the application.
	core.closeMeshLocked()
	core.app.Shutdown()
	core.app = nil
	core.passwords = nil
	core.removeAllExpiring()

	// 2. The real data becomes unreachable at once: renamed into a hidden
	// quarantine, overwritten and deleted right after the unlock answers.
	quarantine, err := privacy.QuarantineForDuress(core.root, decoy.Directories)
	if quarantine != "" {
		core.wipes.Add(1)
		go func() {
			defer core.wipes.Done()
			if privacy.EraseQuarantine(quarantine) != nil {
				_ = privacy.EraseQuarantine(quarantine) // files still closing
			}
			releaseMemory()
		}()
	}
	if err != nil {
		// Something could not be moved (for example a file still held open):
		// erase in place everything that is not the decoy.
		if eraseErr := privacy.EraseForDuressKeeping(core.root, decoy.Directories); eraseErr != nil {
			return nil, eraseErr
		}
	}

	// 3. A fresh installation that knows only the decoy.
	if err := core.restartAppLocked(); err != nil {
		return nil, err
	}
	core.app.LoadProfiles(password)
	for _, profileID := range core.app.ListAllProfiles() {
		core.rememberPassword(profileID, password)
	}
	roots := core.rootProfilesLocked()
	if len(roots) != 1 {
		return nil, fmt.Errorf("the decoy profile could not be loaded")
	}
	core.restoreDecoyHistoryPolicyLocked()
	return roots, nil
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

// builtDecoy is what buildDecoyLocked created, root first, even on error (so
// a failed build can be erased).
type builtDecoy struct {
	rootID      string
	onions      []string
	directories []string
}

// buildDecoyLocked creates the decoy root profile and its contacts. Caller
// holds core.mu.
func (core *officialCore) buildDecoyLocked(password string, decoy privacy.DecoySettings) (builtDecoy, error) {
	var built builtDecoy
	before := profileDirectories(core.root)
	rootID := core.app.CreateProfile(decoy.ProfileName, password, false)
	if rootID == "" {
		return built, fmt.Errorf("Cwtch could not create the encrypted profile")
	}
	built.rootID = rootID
	built.onions = append(built.onions, rootID)
	for name := range profileDirectories(core.root) {
		if !before[name] {
			built.directories = append(built.directories, name)
		}
	}
	root := core.app.GetPeer(rootID)
	if root == nil {
		return built, fmt.Errorf("Cwtch did not register the encrypted profile")
	}
	if len(built.directories) != 1 {
		return built, fmt.Errorf("could not locate the decoy profile directory")
	}
	keepRootOffline(root)
	core.app.DeactivatePeerEngine(rootID)
	core.rememberPassword(rootID, password)

	contactVault := newVault()
	offset, err := randomIndex(len(decoyConversations))
	if err != nil {
		return built, err
	}
	for index, label := range decoy.Contacts {
		script := decoyConversations[(offset+index)%len(decoyConversations)]
		contact, err := core.buildDecoyContactLocked(rootID, password, label, script)
		if contact.SubProfile != "" {
			built.onions = append(built.onions, contact.SubProfile)
		}
		if contact.Directory != "" {
			built.directories = append(built.directories, contact.Directory)
		}
		if err != nil {
			return built, err
		}
		if contact.Directory == "" {
			return built, fmt.Errorf("could not locate a decoy contact directory")
		}
		contactVault.add(contact)
	}
	if err := saveVault(root, contactVault); err != nil {
		return built, err
	}
	return built, nil
}

func (core *officialCore) buildDecoyContactLocked(rootID, password, label string, script []decoyLine) (built vaultContact, err error) {
	// Created without autostart: Cwtch must not start this profile's engine
	// (asynchronously, on the ACN "online" event of the fresh application)
	// while the history is written, so nothing reaches the network.
	onion, directory, err := core.createSubProfileWithAutostartLocked(rootID, password, false)
	if err != nil {
		return vaultContact{}, err
	}
	// On a later error the caller still learns what to erase.
	defer func() {
		if err != nil {
			built = vaultContact{SubProfile: onion, Directory: directory}
		}
	}()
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
	// Cwtch purges unsaved history whenever a profile shuts down, and the
	// pre-built decoy is shut down right after it is built: keep its history
	// until it is opened (restoreDecoyHistoryPolicyLocked).
	if err := profile.SetConversationAttribute(conversationID, saveHistoryPath, event.SaveHistoryConfirmed); err != nil {
		return vaultContact{}, fmt.Errorf("keep decoy history: %w", err)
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
