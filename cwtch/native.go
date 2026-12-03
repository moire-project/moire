package cwtch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cwtchapp "cwtch.im/cwtch/app"
	"cwtch.im/cwtch/event"
	"cwtch.im/cwtch/model/attr"
	"cwtch.im/cwtch/model/constants"
	"cwtch.im/cwtch/peer"
	"cwtch.im/cwtch/settings"
	"git.openprivacy.ca/openprivacy/connectivity"
	cwtchtor "git.openprivacy.ca/openprivacy/connectivity/tor"
	_ "git.openprivacy.ca/openprivacy/go-sqlcipher"
	"moire/privacy"
)

const peerKeyExchangeTimeout = 15 * time.Second

type officialCore struct {
	mu   sync.Mutex
	app  cwtchapp.Application
	acn  connectivity.ACN
	root string
	lock *instanceLock

	// passwords maps each loaded profile to the password that unlocked it.
	// It is kept in RAM only, so per-contact sub-profiles can be created with
	// the same SQLCipher password as their root profile.
	passwords map[string]string

	// activeAddress / activePeer are the open root profile. The root profile
	// never goes online: it only stores the encrypted contact vault.
	activeAddress string
	activePeer    peer.CwtchPeer

	// meshMu guards mesh (vault, sub-profiles, Key Mesh sessions). Lock order:
	// mu -> meshMu -> coverMu / expiryMu. Event forwarders take only meshMu.
	meshMu sync.Mutex
	mesh   *meshState

	coverMu       sync.RWMutex
	coverEnabled  bool
	chaffSent     int64
	chaffFiltered int64
	coverCancel   context.CancelFunc
	coverDone     chan struct{}
	expiryCancel  context.CancelFunc
	expiryDone    chan struct{}
	// handshake scheduler: re-drives unfinished invitation handshakes.
	handshakeCancel context.CancelFunc
	handshakeDone   chan struct{}
	expiryMu        sync.Mutex
	expiring        map[expiringMessageKey]int64
	events          chan Event

	// sendRaw delivers one Cwtch message; tests replace it to relay messages
	// between two in-process cores.
	sendRaw func(peer.CwtchPeer, int, string) (int, error)

	// systemTor is set when MOIRÉ is attached to the system Tor (Tails).
	systemTor bool
	// Tor watchdog (tor_watchdog.go). torOffline is set only by the watchdog
	// after it observed the circuit down; while it is set, real messages are
	// queued in RAM instead of being handed to Cwtch, which would drop them.
	watchdogCancel context.CancelFunc
	watchdogDone   chan struct{}
	watchdogMu     sync.Mutex
	torOffline     atomic.Bool
	// peerReachable reports whether a contact's connection is authenticated;
	// tests replace it (their Cwtch peers never connect).
	peerReachable func(*subProfile, *vaultContact) bool
	// roundDispatchWindow bounds the random dispatch offsets of one cover
	// round; tests shorten it.
	roundDispatchWindow time.Duration
	// wipes tracks background erasure of a duress quarantine (duress.go);
	// Stop and NukeData wait for it.
	wipes sync.WaitGroup
}

var _ Core = (*officialCore)(nil)

func NewOfficialCore() Core {
	return &officialCore{events: make(chan Event, 64)}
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
	if config.TorExecutable == "" && !config.SystemTor {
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
	torExecutable := ""
	if !config.SystemTor {
		torExecutable, err = exec.LookPath(config.TorExecutable)
		if err != nil {
			return fmt.Errorf("find Tor executable: %w", err)
		}
		torExecutable, err = filepath.Abs(torExecutable)
		if err != nil {
			return fmt.Errorf("resolve Tor executable: %w", err)
		}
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
	var acn connectivity.ACN
	if config.SystemTor {
		acn, err = startSystemTor(ctx, config.DataDirectory, torDirectory, config.TorControlAddresses)
	} else {
		acn, err = startIsolatedTor(ctx, config.DataDirectory, torDirectory, torExecutable, config.TorSocks5Proxy)
	}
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
	core.systemTor = config.SystemTor
	core.startTorWatchdogLocked()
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
	reapOrphanTor(torDirectory)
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
		// A Tor that started but could not be taken over must not linger.
		reapOrphanTor(torDirectory)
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
			"PidFile " + strconv.Quote(filepath.Join(torDirectory, torPIDFile)),
		})
	if socks5Proxy != "" {
		torrc.WithCustom([]string{"Socks5Proxy " + socks5Proxy})
	}
	if err := torrc.Build(filepath.Join(torDirectory, "torrc")); err != nil {
		return fmt.Errorf("write Cwtch Tor configuration: %w", err)
	}
	return nil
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
	// A profile password equal to the panic or duress password would make
	// that profile impossible to unlock.
	if panicMatch, err := privacy.MatchesPanicPassword(core.root, password); err == nil && panicMatch {
		return "", fmt.Errorf("the profile password must differ from the panic and duress passwords")
	}
	if _, duress, err := privacy.MatchDuressPassword(core.root, password); err == nil && duress {
		return "", fmt.Errorf("the profile password must differ from the panic and duress passwords")
	}
	// The root profile only holds the contact vault and never goes online.
	profileID := core.app.CreateProfile(name, password, false)
	if profileID == "" {
		return "", fmt.Errorf("Cwtch could not create the encrypted profile")
	}
	if profile := core.app.GetPeer(profileID); profile != nil {
		keepRootOffline(profile)
	}
	core.rememberPassword(profileID, password)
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

	before := make(map[string]bool)
	for _, profileID := range core.app.ListAllProfiles() {
		before[profileID] = true
	}
	core.app.LoadProfiles(password)
	all := core.app.ListAllProfiles()
	for _, profileID := range all {
		if !before[profileID] {
			core.rememberPassword(profileID, password)
		}
	}
	if directoryCount > len(all) && len(all) == len(before) {
		return nil, fmt.Errorf("no profile could be unlocked; verify the password and profile data")
	}
	return core.rootProfilesLocked(), nil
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
	return core.rootProfilesLocked(), nil
}

// rootProfilesLocked lists loaded profiles that are not per-contact
// sub-profiles, and keeps every root profile offline.
func (core *officialCore) rootProfilesLocked() []string {
	roots := make([]string, 0)
	for _, profileID := range core.app.ListAllProfiles() {
		profile := core.app.GetPeer(profileID)
		if profile == nil {
			continue
		}
		if owner, ok := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, subProfileOfAttribute); ok && owner != "" {
			continue
		}
		keepRootOffline(profile)
		core.app.DeactivatePeerEngine(profileID)
		roots = append(roots, profileID)
	}
	sort.Strings(roots)
	return roots
}

// keepRootOffline stops Cwtch from publishing the root profile's long-term
// onion address when Tor finishes bootstrapping. Contacts only ever see the
// per-contact sub-profile addresses.
func keepRootOffline(profile peer.CwtchPeer) {
	profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, constants.PeerAutostart, event.False)
	profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, constants.PeerAppearOffline, event.True)
}

func (core *officialCore) rememberPassword(profileID, password string) {
	if core.passwords == nil {
		core.passwords = make(map[string]string)
	}
	core.passwords[profileID] = password
}

// shutdownLocked stops everything that depends on the open profile and Tor.
func (core *officialCore) shutdownLocked() {
	core.stopTorWatchdogLocked()
	core.closeMeshLocked()
	if core.app != nil {
		core.app.Shutdown()
		core.app = nil
	}
	if core.acn != nil {
		core.acn.Close()
		core.acn = nil
	}
	core.activeAddress = ""
	core.activePeer = nil
	core.passwords = nil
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
	core.shutdownLocked()
	// Never exit while real data from a duress unlock is still being erased.
	core.waitForWipes()
	core.root = ""
	core.lock.Release()
	core.lock = nil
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
	if _, duress, err := privacy.MatchDuressPassword(core.root, password); err != nil {
		return err
	} else if duress {
		return fmt.Errorf("panic password must differ from the duress password")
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
	// A duress quarantine still being erased would race the nuke.
	core.waitForWipes()
	root := core.root
	core.shutdownLocked()
	// Windows refuses to delete a locked file, and the directory is about to
	// disappear anyway.
	core.lock.Release()
	core.lock = nil
	releaseMemory()
	if err := privacy.NukeDataDirectory(root); err != nil {
		return err
	}
	releaseMemory()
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
