package cwtch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	moiretor "moire/internal/tor"
	"moire/privacy"
)

var (
	ErrCoreUnavailable = errors.New("Cwtch core adapter is not configured")
	ErrCoreNotStarted  = errors.New("Cwtch core is not started")
	profileNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

type CoreConfig struct {
	DataDirectory      string
	ProfilesDirectory  string
	DatabasesDirectory string
	TorDirectory       string
	TorExecutable      string
	TorSocks5Proxy     string
	// SystemTor attaches to an existing Tor control port (Tails) instead of
	// starting a private Tor; TorExecutable and TorSocks5Proxy are unused.
	SystemTor bool
	// TorControlAddresses are the system Tor control ports to try, in
	// order; empty means 127.0.0.1:951 then 127.0.0.1:9051.
	TorControlAddresses []string
}

// TorOptions selects how the engine reaches Tor.
type TorOptions struct {
	Executable  string
	Socks5Proxy string
	// System attaches to the system Tor's control port and never starts a
	// Tor process. ControlAddresses are tried in order (default: Tails'
	// onion-grater on 127.0.0.1:951, then 127.0.0.1:9051).
	System           bool
	ControlAddresses []string
}

type Core interface {
	Start(context.Context, CoreConfig) error
	CreateProfile(context.Context, string, string) (string, error)
	LoadProfiles(context.Context, string) ([]string, error)
	ListProfiles(context.Context) ([]string, error)
	Stop(context.Context) error
}

type panicSecurityCore interface {
	SetPanicPassword(context.Context, string) error
	MatchesPanicPassword(context.Context, string) (bool, error)
	NukeData(context.Context) error
}

type Engine struct {
	paths   privacy.Paths
	core    Core
	mu      sync.Mutex
	started bool
}

func NewEngine(executablePath string, core Core) (*Engine, error) {
	paths, err := privacy.PathsBesideExecutable(executablePath)
	if err != nil {
		return nil, err
	}
	return &Engine{paths: paths, core: core}, nil
}

func (engine *Engine) Paths() privacy.Paths {
	return engine.paths
}

func (engine *Engine) ProfileDirectory(profileID string) (string, error) {
	if !profileNamePattern.MatchString(profileID) {
		return "", fmt.Errorf("invalid profile ID %q", profileID)
	}
	return filepath.Join(engine.paths.Profiles, profileID), nil
}

func (engine *Engine) Start(ctx context.Context, torExecutable string) error {
	return engine.StartWithTorProxy(ctx, torExecutable, "")
}

func (engine *Engine) StartWithTorProxy(ctx context.Context, torExecutable, torSocks5Proxy string) error {
	return engine.StartWithOptions(ctx, TorOptions{Executable: torExecutable, Socks5Proxy: torSocks5Proxy})
}

func (engine *Engine) StartWithOptions(ctx context.Context, options TorOptions) error {
	torExecutable, torSocks5Proxy := options.Executable, options.Socks5Proxy
	if options.System {
		torExecutable, torSocks5Proxy = "", ""
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if engine.core == nil {
		return ErrCoreUnavailable
	}
	if engine.started {
		return fmt.Errorf("Cwtch core is already started")
	}
	if ctx == nil {
		return fmt.Errorf("start context is required")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start Cwtch core: %w", err)
	}
	if strings.TrimSpace(torExecutable) == "" && !options.System {
		return fmt.Errorf("Tor executable path is required")
	}
	if options.System {
		for _, address := range options.ControlAddresses {
			if _, err := moiretor.ParseControlAddress(address); err != nil {
				return fmt.Errorf("invalid system Tor control address: %w", err)
			}
		}
	}
	proxy, err := validateTorSocks5Proxy(torSocks5Proxy)
	if err != nil {
		return err
	}

	if err := privacy.PrepareDataDirectory(engine.paths.Root); err != nil {
		return err
	}
	if err := privacy.EnsureAccessGuard(engine.paths.Root); err != nil {
		return err
	}
	// Real data quarantined by a duress unlock that was interrupted (power
	// loss, killed process) is destroyed before anything else runs.
	if err := privacy.EraseLeftoverQuarantines(engine.paths.Root); err != nil {
		return fmt.Errorf("erase interrupted duress quarantine: %w", err)
	}
	for _, directory := range []string{
		engine.paths.Profiles,
		engine.paths.Databases,
		engine.paths.Tor,
	} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return fmt.Errorf("create portable engine directory %q: %w", directory, err)
		}
	}

	config := CoreConfig{
		DataDirectory:       engine.paths.Root,
		ProfilesDirectory:   engine.paths.Profiles,
		DatabasesDirectory:  engine.paths.Databases,
		TorDirectory:        engine.paths.Tor,
		TorExecutable:       torExecutable,
		TorSocks5Proxy:      proxy,
		SystemTor:           options.System,
		TorControlAddresses: append([]string(nil), options.ControlAddresses...),
	}
	if err := engine.core.Start(ctx, config); err != nil {
		return fmt.Errorf("start official Cwtch core: %w", err)
	}
	engine.started = true
	return nil
}

func (engine *Engine) CreateProfile(ctx context.Context, name, password string) (string, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if err := engine.ensureStarted(ctx); err != nil {
		return "", err
	}
	if strings.TrimSpace(name) == "" {
		return "", fmt.Errorf("profile name is required")
	}
	if password == "" {
		return "", fmt.Errorf("profile password is required")
	}
	profileID, err := engine.core.CreateProfile(ctx, name, password)
	if err != nil {
		return "", fmt.Errorf("create encrypted Cwtch profile: %w", err)
	}
	if profileID == "" {
		return "", fmt.Errorf("Cwtch did not return a profile ID")
	}
	return profileID, nil
}

func (engine *Engine) LoadProfiles(ctx context.Context, password string) ([]string, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if err := engine.ensureStarted(ctx); err != nil {
		return nil, err
	}
	if password == "" {
		return nil, fmt.Errorf("profile password is required")
	}
	profiles, err := engine.core.LoadProfiles(ctx, password)
	if err != nil {
		return nil, fmt.Errorf("load encrypted Cwtch profiles: %w", err)
	}
	return profiles, nil
}

func (engine *Engine) ListProfiles(ctx context.Context) ([]string, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if err := engine.ensureStarted(ctx); err != nil {
		return nil, err
	}
	profiles, err := engine.core.ListProfiles(ctx)
	if err != nil {
		return nil, fmt.Errorf("list Cwtch profiles: %w", err)
	}
	return profiles, nil
}

func (engine *Engine) SetPanicPassword(ctx context.Context, password string) error {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if err := engine.ensureStarted(ctx); err != nil {
		return err
	}
	core, ok := engine.core.(panicSecurityCore)
	if !ok {
		return fmt.Errorf("Cwtch core does not support panic mode")
	}
	if err := core.SetPanicPassword(ctx, password); err != nil {
		return fmt.Errorf("configure panic mode: %w", err)
	}
	return nil
}

func (engine *Engine) MatchesPanicPassword(ctx context.Context, password string) (bool, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if err := engine.ensureStarted(ctx); err != nil {
		return false, err
	}
	core, ok := engine.core.(panicSecurityCore)
	if !ok {
		return false, fmt.Errorf("Cwtch core does not support panic mode")
	}
	return core.MatchesPanicPassword(ctx, password)
}

func (engine *Engine) NukeData(ctx context.Context) error {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if err := engine.ensureStarted(ctx); err != nil {
		return err
	}
	core, ok := engine.core.(panicSecurityCore)
	if !ok {
		return fmt.Errorf("Cwtch core does not support panic mode")
	}
	if err := core.NukeData(ctx); err != nil {
		return fmt.Errorf("destroy MOIRÉ profile data: %w", err)
	}
	return nil
}

func (engine *Engine) Stop(ctx context.Context) error {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if engine.core == nil {
		return ErrCoreUnavailable
	}
	if !engine.started {
		return nil
	}
	if ctx == nil {
		return fmt.Errorf("stop context is required")
	}
	if err := engine.core.Stop(ctx); err != nil {
		return fmt.Errorf("stop official Cwtch core: %w", err)
	}
	engine.started = false
	return nil
}

func (engine *Engine) ensureStarted(ctx context.Context) error {
	if engine.core == nil {
		return ErrCoreUnavailable
	}
	if !engine.started {
		return ErrCoreNotStarted
	}
	if ctx == nil {
		return fmt.Errorf("operation context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

type duressCore interface {
	SetDuressPassword(context.Context, string, privacy.DecoySettings) error
	TriggerDuressIfMatches(context.Context, string) ([]string, bool, error)
}

// SetDuressPassword configures the duress password and its decoy profile.
func (engine *Engine) SetDuressPassword(ctx context.Context, password string, decoy privacy.DecoySettings) error {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if err := engine.ensureStarted(ctx); err != nil {
		return err
	}
	core, ok := engine.core.(duressCore)
	if !ok {
		return fmt.Errorf("Cwtch core does not support the duress password")
	}
	if err := core.SetDuressPassword(ctx, password, decoy); err != nil {
		return fmt.Errorf("configure duress password: %w", err)
	}
	return nil
}

// TriggerDuressIfMatches replaces the real data with the decoy profile when
// password is the duress password, and returns the loaded profiles as
// LoadProfiles would.
func (engine *Engine) TriggerDuressIfMatches(ctx context.Context, password string) ([]string, bool, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if err := engine.ensureStarted(ctx); err != nil {
		return nil, false, err
	}
	core, ok := engine.core.(duressCore)
	if !ok {
		return nil, false, nil
	}
	return core.TriggerDuressIfMatches(ctx, password)
}
