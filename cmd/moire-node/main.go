//go:build linux

// Command moire-node runs MOIRÉ headless and always on (Raspberry Pi or any
// Linux server), for systemd.
//
// It starts the same engine as moire-bridge, attached to the system Tor
// (MOIRE_TOR_MODE=system by default; control port 9051, cookie
// authentication), and keeps it running whether or not a controller is
// connected. The bridge protocol (JSON lines, exactly as moire-bridge speaks
// on stdin/stdout) is served on a Unix socket that only the node's own user
// may connect to; one controller at a time, for example over SSH:
//
//	ssh -t pi 'socat - UNIX-CONNECT:/run/moire-node/control.sock'
//
// The open profile, its onion services and every incoming message stay on
// the node while no controller is connected.
//
// Optional unattended unlock: when systemd passes a credential named
// "moire-password" (LoadCredential=/LoadCredentialEncrypted=), the node
// unlocks with it at start and opens the single root profile. The password
// never appears in the environment, the command line or the unit file.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	cwtchtor "git.openprivacy.ca/openprivacy/connectivity/tor"
	"git.openprivacy.ca/openprivacy/log"
	"golang.org/x/sys/unix"
	"moire/bridge"
	"moire/cwtch"
)

const (
	defaultSocketName = "control.sock"
	credentialName    = "moire-password"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "moire-node:", bridge.UserFacing(err.Error()))
		os.Exit(1)
	}
}

func run() error {
	log.SetLevel(log.LevelError)
	log.AddPrivacyFilter(cwtchtor.IsValidHostname)
	log.SetPrivacyFilterReplace(true)

	if strings.TrimSpace(os.Getenv("MOIRE_TOR_MODE")) == "" {
		// A node never starts its own Tor: it uses the system Tor daemon.
		_ = os.Setenv("MOIRE_TOR_MODE", "system")
	}
	if !cwtch.SystemTorModeRequested() {
		return fmt.Errorf("moire-node requires MOIRE_TOR_MODE=system")
	}
	addresses, err := cwtch.SystemTorControlAddresses()
	if err != nil {
		return err
	}
	if strings.TrimSpace(os.Getenv("MOIRE_DATA_DIR")) == "" {
		return fmt.Errorf("set MOIRE_DATA_DIR (the unit file uses /var/lib/moire)")
	}
	socketPath, err := controlSocketPath()
	if err != nil {
		return err
	}

	executablePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve node executable path: %w", err)
	}
	engine, err := cwtch.NewEngine(executablePath, cwtch.NewOfficialCore())
	if err != nil {
		return fmt.Errorf("initialize engine: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := engine.StartWithOptions(ctx, cwtch.TorOptions{System: true, ControlAddresses: addresses}); err != nil {
		return err
	}
	defer func() { _ = engine.Stop(context.Background()) }()

	if password, ok, err := readCredential(os.Getenv("CREDENTIALS_DIRECTORY"), credentialName); err != nil {
		return err
	} else if ok {
		err := unlockSingleProfile(ctx, engine, password)
		clear(password)
		if err != nil {
			return fmt.Errorf("unattended unlock: %w", err)
		}
	}

	server, err := bridge.NewServer(engine)
	if err != nil {
		return err
	}
	listener, err := listenControlSocket(socketPath)
	if err != nil {
		return err
	}
	defer listener.Close()
	notifyReady()
	return serveControllers(ctx, server, listener)
}

// controlSocketPath is MOIRE_NODE_SOCKET, else control.sock in systemd's
// RuntimeDirectory.
func controlSocketPath() (string, error) {
	if path := strings.TrimSpace(os.Getenv("MOIRE_NODE_SOCKET")); path != "" {
		return path, nil
	}
	if runtime := strings.TrimSpace(os.Getenv("RUNTIME_DIRECTORY")); runtime != "" {
		return filepath.Join(strings.Split(runtime, ":")[0], defaultSocketName), nil
	}
	return "", fmt.Errorf("set MOIRE_NODE_SOCKET or run under systemd with RuntimeDirectory=")
}

// listenControlSocket creates the controller socket, owner-only.
func listenControlSocket(path string) (*net.UnixListener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to replace %s: not a socket", path)
		}
		_ = os.Remove(path) // stale socket of a previous run
	}
	previous := syscall.Umask(0o177)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(previous)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return nil, err
	}
	listener.SetUnlinkOnClose(true)
	return listener, nil
}

// serveControllers serves one controller at a time until ctx ends. The
// engine keeps running between connections.
func serveControllers(ctx context.Context, server *bridge.Server, listener *net.UnixListener) error {
	go func() {
		<-ctx.Done()
		listener.Close()
	}()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept controller: %w", err)
		}
		if !sameUser(conn) {
			conn.Close()
			continue
		}
		connCtx, cancel := context.WithCancel(ctx)
		go func() {
			<-connCtx.Done()
			conn.Close() // unblocks Serve when the node stops
		}()
		_ = server.Serve(connCtx, conn, conn)
		cancel()
		conn.Close()
	}
}

// sameUser accepts only a controller running as the node's own user (the
// socket mode already enforces this; SO_PEERCRED makes it explicit).
func sameUser(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var credentials *unix.Ucred
	var credentialErr error
	if err := raw.Control(func(fd uintptr) {
		credentials, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credentialErr != nil || credentials == nil {
		return false
	}
	return int(credentials.Uid) == os.Getuid()
}

// readCredential reads a systemd credential; ok is false when none is set.
func readCredential(directory, name string) ([]byte, bool, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, false, nil
	}
	data, err := os.ReadFile(filepath.Join(directory, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read credential %s: %w", name, err)
	}
	// No string copy here: Go strings cannot be wiped.
	password := append([]byte(nil), bytes.TrimRight(data, "\r\n")...)
	clear(data)
	if len(password) == 0 {
		return nil, false, fmt.Errorf("credential %s is empty", name)
	}
	return password, true, nil
}

type unlocker interface {
	LoadProfiles(context.Context, string) ([]string, error)
	OpenProfile(context.Context, string) (cwtch.ProfileInfo, error)
}

// unlockSingleProfile unlocks and opens the node's only root profile.
func unlockSingleProfile(ctx context.Context, engine unlocker, password []byte) error {
	roots, err := engine.LoadProfiles(ctx, string(password))
	if err != nil {
		return err
	}
	if len(roots) != 1 {
		return fmt.Errorf("expected exactly one profile for this password, found %d", len(roots))
	}
	_, err = engine.OpenProfile(ctx, roots[0])
	return err
}

// notifyReady tells systemd (Type=notify) that the control socket is up.
func notifyReady() {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return
	}
	if strings.HasPrefix(socket, "@") {
		socket = "\x00" + socket[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("READY=1\nSTATUS=MOIRÉ node running over Tor"))
}
