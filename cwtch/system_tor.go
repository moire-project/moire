package cwtch

// System Tor mode (Tails OS).
//
// On Tails the firewall only lets the desktop user reach Tails' own Tor:
// SOCKS on 127.0.0.1:9050 and a *filtered* control port on 127.0.0.1:9051
// served by onion-grater (which proxies /run/tor/control and only forwards
// the commands allowed by a profile in /etc/onion-grater.d/). A private Tor
// process started by MOIRÉ cannot reach the network there and would compete
// with the system Tor, so in this mode MOIRÉ never launches Tor: it attaches
// to the existing control port, and every onion service is created with
// ADD_ONION on the system Tor.
//
// The mode is fail-closed: if the control port cannot be reached or refuses a
// command MOIRÉ needs, start-up fails with an explanation. There is no
// fallback to a bundled Tor and no clearnet path.

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"git.openprivacy.ca/openprivacy/bine/control"
	"git.openprivacy.ca/openprivacy/connectivity"
	cwtchtor "git.openprivacy.ca/openprivacy/connectivity/tor"
)

// DefaultSystemTorControlPort is the control port of Tails' onion-grater.
const DefaultSystemTorControlPort = 9051

// TailsOnionGraterScript is the helper shipped in the Tails package that
// installs MOIRÉ's onion-grater profile.
const TailsOnionGraterScript = "setup-tails-onion-grater.sh"

// systemTorCookiePaths are the cookie files tried when the control port asks
// for cookie authentication and does not name a readable cookie itself.
var systemTorCookiePaths = []string{
	"/run/tor/control.authcookie",
	"/var/run/tor/control.authcookie",
}

// tailsMarkers are files whose presence identifies Tails OS.
var tailsMarkers = []string{
	"/usr/local/bin/tails-shell-library",
	"/usr/local/lib/tails-shell-library",
}

// IsTails reports whether MOIRÉ runs on Tails OS.
func IsTails() bool {
	return isTails("/etc/os-release", tailsMarkers)
}

func isTails(osRelease string, markers []string) bool {
	if content, err := os.ReadFile(osRelease); err == nil {
		for _, line := range strings.Split(string(content), "\n") {
			key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			value = strings.ToUpper(strings.Trim(value, `"'`))
			switch key {
			case "ID", "NAME", "TAILS_PRODUCT_NAME":
				if value == "TAILS" || strings.HasPrefix(value, "TAILS ") {
					return true
				}
			}
		}
	}
	for _, marker := range markers {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	return false
}

// systemTorAuthenticator authenticates to an existing Tor control port:
// onion-grater offers NULL authentication; a plain system Tor is accepted
// with its authentication cookie when the user may read it.
type systemTorAuthenticator struct {
	cookiePaths []string
}

func (auth systemTorAuthenticator) Authenticate(conn *control.Conn) error {
	if conn.Authenticated {
		return nil
	}
	info, err := conn.ProtocolInfo()
	if err != nil {
		return fmt.Errorf("query Tor control port authentication: %w", err)
	}
	if info.HasAuthMethod("NULL") {
		return conn.Authenticate("")
	}
	if info.HasAuthMethod("SAFECOOKIE") && info.CookieFile != "" && readableCookie(info.CookieFile) {
		return conn.Authenticate("")
	}
	if info.HasAuthMethod("COOKIE") || info.HasAuthMethod("SAFECOOKIE") {
		paths := auth.cookiePaths
		if paths == nil {
			paths = systemTorCookiePaths
		}
		if info.CookieFile != "" {
			paths = append([]string{info.CookieFile}, paths...)
		}
		for _, path := range paths {
			cookie, err := readCookie(path)
			if err != nil {
				continue
			}
			encoded := hex.EncodeToString(cookie)
			clear(cookie)
			if !info.HasAuthMethod("COOKIE") {
				break
			}
			if _, err := conn.SendRequest("AUTHENTICATE %s", encoded); err != nil {
				return fmt.Errorf("authenticate to Tor with %s: %w", path, err)
			}
			conn.Authenticated = true
			return nil
		}
		return fmt.Errorf("the Tor control port requires cookie authentication, but no readable cookie was found (tried %s)",
			strings.Join(paths, ", "))
	}
	return fmt.Errorf("the Tor control port offers no authentication method MOIRÉ can use (%s)",
		strings.Join(info.AuthMethods, ","))
}

func readableCookie(path string) bool {
	cookie, err := readCookie(path)
	clear(cookie)
	return err == nil
}

func readCookie(path string) ([]byte, error) {
	cookie, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(cookie) != 32 {
		clear(cookie)
		return nil, fmt.Errorf("invalid Tor cookie length %d", len(cookie))
	}
	return cookie, nil
}

// errSystemTorPermission is returned when onion-grater filters a command.
var errSystemTorPermission = errors.New("the Tor control port refused a command MOIRÉ needs")

// systemTorPermissionHint explains how to grant MOIRÉ the commands it needs.
func systemTorPermissionHint() string {
	return "On Tails, allow MOIRÉ in onion-grater once per session: open a " +
		"Terminal in the MOIRÉ folder and run  sudo ./" + TailsOnionGraterScript +
		"  (an administration password must be set in the Tails Welcome Screen)"
}

// controlReply is one complete reply from a Tor control port.
type controlReply struct {
	code  int
	lines []string
}

func (reply controlReply) text() string { return strings.Join(reply.lines, " ") }

// probeConn is a minimal Tor control-protocol client used to check, before
// Cwtch starts, that the system Tor accepts every command MOIRÉ needs.
type probeConn struct {
	conn   net.Conn
	reader *bufio.Reader
}

func (probe *probeConn) request(line string) (controlReply, error) {
	if _, err := probe.conn.Write([]byte(line + "\r\n")); err != nil {
		return controlReply{}, err
	}
	var reply controlReply
	for {
		raw, err := probe.reader.ReadString('\n')
		if err != nil {
			return controlReply{}, err
		}
		raw = strings.TrimRight(raw, "\r\n")
		if len(raw) < 4 {
			return controlReply{}, fmt.Errorf("malformed Tor control reply %q", raw)
		}
		code, err := strconv.Atoi(raw[:3])
		if err != nil {
			return controlReply{}, fmt.Errorf("malformed Tor control reply %q", raw)
		}
		reply.code = code
		reply.lines = append(reply.lines, raw[4:])
		switch raw[3] {
		case ' ':
			return reply, nil
		case '+':
			// Multi-line data until a line with a single ".".
			for {
				data, err := probe.reader.ReadString('\n')
				if err != nil {
					return controlReply{}, err
				}
				if strings.TrimRight(data, "\r\n") == "." {
					break
				}
			}
		case '-':
		default:
			return controlReply{}, fmt.Errorf("malformed Tor control reply %q", raw)
		}
	}
}

func (probe *probeConn) authenticate(cookiePaths []string) error {
	reply, err := probe.request("PROTOCOLINFO 1")
	if err != nil {
		return err
	}
	if reply.code != 250 {
		return fmt.Errorf("PROTOCOLINFO failed: %d %s", reply.code, reply.text())
	}
	methods, cookieFile := "", ""
	for _, line := range reply.lines {
		if !strings.HasPrefix(line, "AUTH ") {
			continue
		}
		for _, field := range strings.Fields(line[5:]) {
			if value, ok := strings.CutPrefix(field, "METHODS="); ok {
				methods = value
			}
			if value, ok := strings.CutPrefix(field, "COOKIEFILE="); ok {
				if unquoted, err := strconv.Unquote(value); err == nil {
					cookieFile = unquoted
				}
			}
		}
	}
	has := func(method string) bool {
		for _, candidate := range strings.Split(methods, ",") {
			if candidate == method {
				return true
			}
		}
		return false
	}
	command := "AUTHENTICATE"
	switch {
	case has("NULL"):
	case has("COOKIE"):
		paths := append([]string(nil), cookiePaths...)
		if cookieFile != "" {
			paths = append([]string{cookieFile}, paths...)
		}
		found := false
		for _, path := range paths {
			if cookie, err := readCookie(path); err == nil {
				command += " " + hex.EncodeToString(cookie)
				clear(cookie)
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("the Tor control port requires cookie authentication, but no readable cookie was found (tried %s)",
				strings.Join(paths, ", "))
		}
	default:
		return fmt.Errorf("the Tor control port offers no authentication method MOIRÉ can use (%s)", methods)
	}
	reply, err = probe.request(command)
	if err != nil {
		return err
	}
	if reply.code != 250 {
		return fmt.Errorf("Tor control port authentication failed: %d %s", reply.code, reply.text())
	}
	return nil
}

// probeSystemTor checks that the control port at address is reachable,
// authenticates, and lets MOIRÉ use every command Cwtch sends: status
// queries, the SOCKS listener lookup and ADD_ONION. ADD_ONION is checked with
// a deliberately invalid (3-byte) key that still matches MOIRÉ's onion-grater
// rule: onion-grater forwards it, Tor rejects it, and no onion service is
// ever published by the probe.
func probeSystemTor(ctx context.Context, address string, cookiePaths []string) error {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("connect to the system Tor control port %s: %w", address, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	probe := &probeConn{conn: conn, reader: bufio.NewReader(conn)}
	if err := probe.authenticate(cookiePaths); err != nil {
		return fmt.Errorf("system Tor control port %s: %w", address, err)
	}
	succeeded := func(r controlReply) bool { return r.code == 250 }
	checks := []struct {
		name, command string
		ok            func(controlReply) bool
	}{
		{"GETINFO net/listeners/socks", "GETINFO net/listeners/socks", succeeded},
		{"GETINFO status/bootstrap-phase", "GETINFO status/bootstrap-phase", succeeded},
		{"GETINFO network-liveness", "GETINFO network-liveness", succeeded},
		{"GETCONF DisableNetwork", "GETCONF DisableNetwork", succeeded},
		// 510 = filtered by onion-grater (or unknown command); any other
		// reply means the command reached Tor, which rejected the bogus key.
		// The key is 3 bytes long, so Tor can never accept it as a key.
		{"ADD_ONION", "ADD_ONION ED25519-V3:AAAA Flags=DiscardPK,Detach Port=9878,127.0.0.1:15000",
			func(r controlReply) bool { return r.code != 510 }},
	}
	for _, check := range checks {
		reply, err := probe.request(check.command)
		if err != nil {
			return fmt.Errorf("system Tor control port %s: %w", address, err)
		}
		if strings.HasPrefix(check.command, "ADD_ONION") && reply.code == 250 {
			// Never expected; make sure nothing stays published.
			for _, line := range reply.lines {
				if id, ok := strings.CutPrefix(line, "ServiceID="); ok {
					_, _ = probe.request("DEL_ONION " + id)
				}
			}
		}
		if !check.ok(reply) {
			return fmt.Errorf("%w: %s (%d %s). %s", errSystemTorPermission, check.name, reply.code, reply.text(), systemTorPermissionHint())
		}
	}
	_, _ = probe.request("QUIT")
	return nil
}

// startSystemTor attaches Cwtch to the already running system Tor. It never
// starts a Tor process: Cwtch's ACN only launches Tor when a torrc exists in
// <root>/tor, so a torrc left by an earlier bundled-Tor run is removed first,
// and no Tor executable is passed.
func startSystemTor(ctx context.Context, root, torDirectory string, controlPort int) (connectivity.ACN, error) {
	if controlPort <= 0 || controlPort > 65535 {
		return nil, fmt.Errorf("invalid system Tor control port %d", controlPort)
	}
	// A Tor left running by an earlier bundled-mode MOIRÉ on this data
	// directory is ours to stop.
	reapOrphanTor(torDirectory)
	if filepath.Clean(torDirectory) != filepath.Join(filepath.Clean(root), "tor") {
		return nil, fmt.Errorf("system Tor mode requires the Tor directory %q", filepath.Join(root, "tor"))
	}
	for _, name := range []string{"torrc", "torrc.defaults"} {
		if err := os.Remove(filepath.Join(torDirectory, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("remove stale Tor configuration: %w", err)
		}
	}
	// Onion-service listeners use the fixed local range 15000-15377, which
	// the Tails helper script opens for the debian-tor user.
	if err := os.Setenv("CWTCH_RESTRICT_PORTS", "true"); err != nil {
		return nil, fmt.Errorf("configure onion-service ports: %w", err)
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(controlPort))
	if err := probeSystemTor(ctx, address, systemTorCookiePaths); err != nil {
		return nil, err
	}
	acn, err := cwtchtor.NewTorACNWithAuth(root, "", torDirectory, controlPort, systemTorAuthenticator{})
	if err != nil {
		if acn != nil {
			acn.Close()
		}
		var noTorrc *cwtchtor.NoTorrcError
		if errors.As(err, &noTorrc) {
			return nil, fmt.Errorf("the system Tor at %s did not accept MOIRÉ (authentication or Tor version check failed); "+
				"MOIRÉ never starts its own Tor in system mode. %s", address, systemTorPermissionHint())
		}
		return nil, fmt.Errorf("attach to the system Tor at %s: %w", address, err)
	}
	if _, statErr := os.Stat(filepath.Join(torDirectory, "torrc")); statErr == nil {
		acn.Close()
		return nil, fmt.Errorf("refusing to run: a torrc appeared in %s while attaching to the system Tor", torDirectory)
	}
	return acn, nil
}

// SystemTorModeRequested reports whether MOIRÉ must use the system Tor: always
// on Tails, or when MOIRE_TOR_MODE=system is set (e.g. Whonix).
func SystemTorModeRequested() bool {
	if IsTails() {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(os.Getenv("MOIRE_TOR_MODE")), "system")
}

// SystemTorControlPort returns MOIRE_TOR_CONTROL_PORT or the Tails default.
func SystemTorControlPort() (int, error) {
	value := strings.TrimSpace(os.Getenv("MOIRE_TOR_CONTROL_PORT"))
	if value == "" {
		return DefaultSystemTorControlPort, nil
	}
	port, err := strconv.Atoi(value)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("invalid MOIRE_TOR_CONTROL_PORT %q", value)
	}
	return port, nil
}
