package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"moire/bridge"
	"moire/cwtch"
	"moire/privacy"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	torExecutable, err := findTorExecutable()
	if err != nil {
		return err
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
	torSocks5Proxy := strings.TrimSpace(os.Getenv("MOIRE_TOR_SOCKS5_PROXY"))
	if err := engine.StartWithTorProxy(ctx, torExecutable, torSocks5Proxy); err != nil {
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
