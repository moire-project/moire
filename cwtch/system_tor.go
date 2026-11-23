package cwtch

// System Tor mode (Tails OS).
//
// On Tails the firewall only lets the desktop user reach Tails' own Tor:
// SOCKS on 127.0.0.1:9050 and a *filtered* control port on 127.0.0.1:951
// served by onion-grater (which proxies Tor's real control port
// 127.0.0.1:9052, closed to the desktop user, and only forwards the commands
// allowed by a profile in /etc/onion-grater.d/). 127.0.0.1:9051 is tried next
// (Whonix, plain system Tor); MOIRE_TOR_CONTROL_ADDR overrides both. Cwtch
// reaches it through an in-process relay (internal/tor) that answers a
// filtered GETINFO net/listeners/socks with 127.0.0.1:9050. A private Tor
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
	moiretor "moire/internal/tor"
)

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

// probeResult describes the control port that passed the probe.
type probeResult struct {
	address string
	// socksFiltered is set when GETINFO net/listeners/socks was refused;
	// the relay then reports moiretor.DefaultSOCKSAddress.
	socksFiltered bool
}

// probeSystemTor connects to the first reachable control address,
// authenticates, and checks that MOIRÉ may use every command Cwtch sends:
// status queries, the SOCKS listener lookup and ADD_ONION. A refused SOCKS
// lookup is tolerated (Tails' SOCKS port 127.0.0.1:9050 is used instead).
// ADD_ONION is checked with a deliberately invalid (3-byte) key that still
// matches MOIRÉ's onion-grater rule: onion-grater forwards it, Tor rejects
// it, and no onion service is ever published by the probe.
func probeSystemTor(ctx context.Context, addresses []string, cookiePaths []string) (probeResult, error) {
	conn, address, err := moiretor.DialFirst(ctx, addresses, 10*time.Second)
	if err != nil {
		return probeResult{}, fmt.Errorf("connect to the system Tor control port: %w", err)
	}
	defer conn.Close()
	result := probeResult{address: address}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	probe := &probeConn{conn: conn, reader: bufio.NewReader(conn)}
	if err := probe.authenticate(cookiePaths); err != nil {
		return result, fmt.Errorf("system Tor control port %s: %w", address, err)
	}
	succeeded := func(r controlReply) bool { return r.code == 250 }
	socksAvailable := func(r controlReply) bool {
		if r.code == 510 || r.code == 552 {
			result.socksFiltered = true
			return true
		}
		return r.code == 250
	}
	checks := []struct {
		name, command string
		ok            func(controlReply) bool
	}{
		{"GETINFO net/listeners/socks", "GETINFO net/listeners/socks", socksAvailable},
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
			return result, fmt.Errorf("system Tor control port %s: %w", address, err)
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
			return result, fmt.Errorf("%w: %s (%d %s). %s", errSystemTorPermission, check.name, reply.code, reply.text(), systemTorPermissionHint())
		}
	}
	_, _ = probe.request("QUIT")
	return result, nil
}

// relayedACN closes the control-port relay together with the ACN.
type relayedACN struct {
	connectivity.ACN
	relay *moiretor.Relay
}

// relayCloseGrace is how long Close lets Cwtch remove its onion services
// (DEL_ONION) before the relay is cut. A variable for tests.
var relayCloseGrace = 10 * time.Second

// Close lets Cwtch close its listeners first, so that its DEL_ONION commands
// still reach Tor and no onion service stays published after MOIRÉ stops. If
// the control port does not answer (onion-grater waiting for a restarting
// Tor), Cwtch's ACN stays locked by the pending query: the relay is then
// closed after relayCloseGrace, which fails that query and lets Close, Nuke
// Mode and Duress finish.
func (acn relayedACN) Close() {
	done := make(chan struct{})
	go func() {
		acn.ACN.Close()
		close(done)
	}()
	select {
	case <-done:
		_ = acn.relay.Close()
	case <-time.After(relayCloseGrace):
		_ = acn.relay.Close()
		select {
		case <-done:
		case <-time.After(relayCloseGrace):
			// Never block shutdown or Nuke Mode on Cwtch's ACN.
		}
	}
}

// startSystemTor attaches Cwtch to the already running system Tor. It never
// starts a Tor process: Cwtch's ACN only launches Tor when a torrc exists in
// <root>/tor, so a torrc left by an earlier bundled-Tor run is removed first,
// and no Tor executable is passed. addresses are the control ports to try,
// in order (see moiretor.ControlAddresses).
func startSystemTor(ctx context.Context, root, torDirectory string, addresses []string) (connectivity.ACN, error) {
	if len(addresses) == 0 {
		addresses = moiretor.DefaultControlAddresses()
	}
	for _, address := range addresses {
		if _, err := moiretor.ParseControlAddress(address); err != nil {
			return nil, fmt.Errorf("invalid system Tor control address: %w", err)
		}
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
	// Onion-service listeners use the fixed local range 15000-15377, the
	// only targets MOIRÉ's onion-grater profile allows in ADD_ONION. Tails'
	// firewall already lets the debian-tor user connect to them.
	if err := os.Setenv("CWTCH_RESTRICT_PORTS", "true"); err != nil {
		return nil, fmt.Errorf("configure onion-service ports: %w", err)
	}
	probed, err := probeSystemTor(ctx, addresses, systemTorCookiePaths)
	if err != nil {
		return nil, err
	}
	// The probed address goes first; the others stay as fallbacks for
	// reconnects (onion-grater restarted on another port, for example).
	upstreams := []string{probed.address}
	for _, address := range addresses {
		if address != probed.address {
			upstreams = append(upstreams, address)
		}
	}
	relay, err := moiretor.NewRelay(upstreams, moiretor.DefaultSOCKSAddress)
	if err != nil {
		return nil, err
	}
	acn, err := cwtchtor.NewTorACNWithAuth(root, "", torDirectory, relay.Port(), systemTorAuthenticator{})
	if err != nil {
		if acn != nil {
			acn.Close()
		}
		_ = relay.Close()
		var noTorrc *cwtchtor.NoTorrcError
		if errors.As(err, &noTorrc) {
			return nil, fmt.Errorf("the system Tor at %s did not accept MOIRÉ (authentication or Tor version check failed); "+
				"MOIRÉ never starts its own Tor in system mode. %s", probed.address, systemTorPermissionHint())
		}
		return nil, fmt.Errorf("attach to the system Tor at %s: %w", probed.address, err)
	}
	if _, statErr := os.Stat(filepath.Join(torDirectory, "torrc")); statErr == nil {
		acn.Close()
		_ = relay.Close()
		return nil, fmt.Errorf("refusing to run: a torrc appeared in %s while attaching to the system Tor", torDirectory)
	}
	return relayedACN{ACN: acn, relay: relay}, nil
}

// SystemTorModeRequested reports whether MOIRÉ must use the system Tor: always
// on Tails, or when MOIRE_TOR_MODE=system is set (e.g. Whonix).
func SystemTorModeRequested() bool {
	if IsTails() {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(os.Getenv("MOIRE_TOR_MODE")), "system")
}

// SystemTorControlAddresses returns the control ports to try, in order:
// MOIRE_TOR_CONTROL_ADDR, else MOIRE_TOR_CONTROL_PORT, else Tails'
// onion-grater (127.0.0.1:951) followed by 127.0.0.1:9051.
func SystemTorControlAddresses() ([]string, error) {
	return moiretor.ControlAddresses(os.Getenv)
}
