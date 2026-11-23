package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	cwtchtor "git.openprivacy.ca/openprivacy/connectivity/tor"
	"git.openprivacy.ca/openprivacy/log"
	"moire/bridge"
	"moire/cwtch"
	"moire/privacy"
)

func main() {
	if err := run(); err != nil {
		// stderr is shown by the UI when the bridge cannot start.
		fmt.Fprintln(os.Stderr, bridge.UserFacing(err.Error()))
		os.Exit(1)
	}
}

func run() error {
	// Cwtch and its Tor library log to stderr, which the UI keeps for error
	// reports: log errors only, with onion addresses redacted.
	log.SetLevel(log.LevelError)
	log.AddPrivacyFilter(cwtchtor.IsValidHostname)
	log.SetPrivacyFilterReplace(true)

	options := cwtch.TorOptions{}
	if cwtch.SystemTorModeRequested() {
		// Tails: attach to the system Tor through onion-grater; never start
		// a Tor process and never use a bundled executable.
		addresses, err := cwtch.SystemTorControlAddresses()
		if err != nil {
			return err
		}
		options.System = true
		options.ControlAddresses = addresses
	} else {
		torExecutable, err := findTorExecutable()
		if err != nil {
			return err
		}
		options.Executable = torExecutable
		options.Socks5Proxy = strings.TrimSpace(os.Getenv("MOIRE_TOR_SOCKS5_PROXY"))
	}
	executablePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve bridge executable path: %w", err)
	}
	if err := privacy.MigrateLegacyDataDirectory(executablePath); err != nil {
		return fmt.Errorf("migrate MOIRÉ data directory: %w", err)
	}
	engine, err := cwtch.NewEngine(executablePath, cwtch.NewOfficialCore())
	if err != nil {
		return fmt.Errorf("initialize Cwtch engine: %w", err)
	}
	ctx := context.Background()
	if err := engine.StartWithOptions(ctx, options); err != nil {
		return err
	}

	server, err := bridge.NewServer(engine)
	if err != nil {
		_ = engine.Stop(ctx)
		return err
	}
	serveErr := server.Serve(ctx, os.Stdin, os.Stdout)
	stopErr := engine.Stop(ctx)
	if serveErr != nil {
		return serveErr
	}
	if stopErr != nil {
		return stopErr
	}
	return nil
}

func findTorExecutable() (string, error) {
	if configured := strings.TrimSpace(os.Getenv("MOIRE_TOR_EXECUTABLE")); configured != "" {
		path, err := exec.LookPath(configured)
		if err != nil {
			return "", fmt.Errorf("find MOIRE_TOR_EXECUTABLE: %w", err)
		}
		return path, nil
	}
	names := []string{"tor", "tor.exe"}
	if runtime.GOOS == "windows" {
		names = []string{"tor.exe", "tor"}
	}
	for _, name := range names {
		path, err := exec.LookPath(name)
		if err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("Tor executable was not found on PATH; set MOIRE_TOR_EXECUTABLE")
}
