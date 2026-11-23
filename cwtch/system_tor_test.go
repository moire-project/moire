package cwtch

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestIsTailsDetection(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tails := write("tails", "NAME=\"Tails\"\nID=\"tails\"\nTAILS_PRODUCT_NAME=\"Tails\"\n")
	debian := write("debian", "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nID=debian\n")
	marker := write("tails-shell-library", "")
	missing := filepath.Join(dir, "missing")

	if !isTails(tails, nil) {
		t.Fatal("Tails os-release was not detected")
	}
	if isTails(debian, []string{missing}) {
		t.Fatal("Debian was detected as Tails")
	}
	if !isTails(debian, []string{missing, marker}) {
		t.Fatal("the tails-shell-library marker was not detected")
	}
	if isTails(missing, nil) {
		t.Fatal("a missing os-release was detected as Tails")
	}
}

// fakeControlPort speaks enough of the Tor control protocol (as filtered by
// onion-grater) for MOIRÉ's probe and for Cwtch's ACN to attach.
type fakeControlPort struct {
	t        *testing.T
	listener net.Listener
	methods  string
	cookie   string // expected hex cookie for COOKIE authentication
	filtered map[string]bool

	mu       sync.Mutex
	commands []string
}

func newFakeControlPort(t *testing.T, methods string, filtered ...string) *fakeControlPort {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &fakeControlPort{t: t, listener: listener, methods: methods, filtered: map[string]bool{}}
	for _, command := range filtered {
		server.filtered[command] = true
	}
	go server.serve()
	t.Cleanup(func() { _ = listener.Close() })
	return server
}

func (server *fakeControlPort) port() int {
	return server.listener.Addr().(*net.TCPAddr).Port
}

func (server *fakeControlPort) address() string {
	return "127.0.0.1:" + strconv.Itoa(server.port())
}

func (server *fakeControlPort) seen() []string {
	server.mu.Lock()
	defer server.mu.Unlock()
	return append([]string(nil), server.commands...)
}

func (server *fakeControlPort) serve() {
	for {
		conn, err := server.listener.Accept()
		if err != nil {
			return
		}
		go server.handle(conn)
	}
}

func (server *fakeControlPort) handle(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	authenticated := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		server.mu.Lock()
		server.commands = append(server.commands, line)
		server.mu.Unlock()
		verb := strings.Fields(line + " x")[0]
		reply := "510 Unrecognized command"
		switch {
		case server.filtered[verb] || server.filtered[line]:
			reply = "510 Command filtered"
		case verb == "PROTOCOLINFO":
			reply = "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=" + server.methods + "\r\n250-VERSION Tor=\"0.4.8.16\"\r\n250 OK"
		case verb == "AUTHENTICATE":
			if server.cookie != "" && line != "AUTHENTICATE "+server.cookie {
				reply = "515 Authentication failed"
			} else {
				authenticated = true
				reply = "250 OK"
			}
		case !authenticated:
			reply = "514 Authentication required."
		case line == "GETINFO net/listeners/socks":
			reply = "250-net/listeners/socks=\"127.0.0.1:9050\" \"127.0.0.1:9062\"\r\n250 OK"
		case line == "GETINFO status/bootstrap-phase":
			reply = "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK"
		case line == "GETINFO network-liveness":
			reply = "250-network-liveness=up\r\n250 OK"
		case line == "GETCONF DisableNetwork":
			reply = "250 DisableNetwork=0"
		case verb == "ADD_ONION":
			reply = "512 Failed to decode ED25519-V3 key"
		case verb == "QUIT":
			_, _ = conn.Write([]byte("250 closing connection\r\n"))
			return
		}
		if _, err := conn.Write([]byte(reply + "\r\n")); err != nil {
			return
		}
	}
}

func TestProbeSystemTorAcceptsOnionGraterProfile(t *testing.T) {
	server := newFakeControlPort(t, "NULL")
	if _, err := probeSystemTor(context.Background(), []string{server.address()}, nil); err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	for _, command := range server.seen() {
		if strings.HasPrefix(command, "ADD_ONION") && !strings.HasPrefix(command, "ADD_ONION ED25519-V3:AAAA ") {
			t.Fatalf("probe sent a decodable onion key: %q", command)
		}
	}
}

func TestProbeSystemTorExplainsFilteredCommands(t *testing.T) {
	for _, filtered := range []string{"ADD_ONION", "GETINFO status/bootstrap-phase", "GETCONF"} {
		server := newFakeControlPort(t, "NULL", filtered)
		_, err := probeSystemTor(context.Background(), []string{server.address()}, nil)
		if !errors.Is(err, errSystemTorPermission) {
			t.Fatalf("filtered %s: err = %v, want a permission error", filtered, err)
		}
		if !strings.Contains(err.Error(), TailsOnionGraterScript) {
			t.Fatalf("filtered %s: error does not explain the fix: %v", filtered, err)
		}
	}
}

func TestProbeSystemTorUsesReadableCookie(t *testing.T) {
	cookie := make([]byte, 32)
	for i := range cookie {
		cookie[i] = byte(i)
	}
	path := filepath.Join(t.TempDir(), "control.authcookie")
	if err := os.WriteFile(path, cookie, 0600); err != nil {
		t.Fatal(err)
	}
	server := newFakeControlPort(t, "COOKIE,SAFECOOKIE")
	server.cookie = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	address := []string{server.address()}
	if _, err := probeSystemTor(context.Background(), address, []string{filepath.Join(t.TempDir(), "missing"), path}); err != nil {
		t.Fatalf("cookie authentication failed: %v", err)
	}
	if _, err := probeSystemTor(context.Background(), address, []string{filepath.Join(t.TempDir(), "missing")}); err == nil ||
		!strings.Contains(err.Error(), "cookie") {
		t.Fatalf("missing cookie: err = %v", err)
	}
}

func TestProbeSystemTorFailsClosedWithoutControlPort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	if _, err := probeSystemTor(context.Background(), []string{address}, nil); err == nil {
		t.Fatal("probe succeeded without a control port")
	}
}

func TestStartSystemTorAttachesWithoutLaunchingTor(t *testing.T) {
	server := newFakeControlPort(t, "NULL")
	root := newDataDir(t)
	torDirectory := filepath.Join(root, "tor")
	if err := os.MkdirAll(torDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	// A torrc left by a bundled-Tor run would let Cwtch start a Tor process.
	if err := os.WriteFile(filepath.Join(torDirectory, "torrc"), []byte("SocksPort 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	acn, err := startSystemTor(context.Background(), root, torDirectory, []string{server.address()})
	if err != nil {
		t.Fatalf("attach to system Tor: %v", err)
	}
	defer acn.Close()
	if _, err := os.Stat(filepath.Join(torDirectory, "torrc")); !os.IsNotExist(err) {
		t.Fatalf("stale torrc was not removed: %v", err)
	}
	if progress, _ := acn.GetBootstrapStatus(); progress != 100 {
		t.Fatalf("bootstrap progress = %d, want 100", progress)
	}
	if os.Getenv("CWTCH_RESTRICT_PORTS") != "true" {
		t.Fatal("onion-service listeners are not restricted to the Tails port range")
	}
}

func TestStartSystemTorRefusesWhenControlPortRefuses(t *testing.T) {
	server := newFakeControlPort(t, "NULL", "ADD_ONION")
	root := newDataDir(t)
	torDirectory := filepath.Join(root, "tor")
	if err := os.MkdirAll(torDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := startSystemTor(context.Background(), root, torDirectory, []string{server.address()}); !errors.Is(err, errSystemTorPermission) {
		t.Fatalf("err = %v, want a permission error", err)
	}
	if entries, _ := os.ReadDir(torDirectory); len(entries) != 0 {
		t.Fatalf("system Tor mode wrote Tor files: %v", entries)
	}
}

func TestSystemTorAuthenticatorFallsBackToCookieFiles(t *testing.T) {
	cookie := make([]byte, 32)
	for i := range cookie {
		cookie[i] = 0xAA
	}
	path := filepath.Join(t.TempDir(), "control.authcookie")
	if err := os.WriteFile(path, cookie, 0600); err != nil {
		t.Fatal(err)
	}
	server := newFakeControlPort(t, "COOKIE")
	server.cookie = strings.Repeat("aa", 32)
	acnRoot := newDataDir(t)
	torDirectory := filepath.Join(acnRoot, "tor")
	_ = os.MkdirAll(torDirectory, 0700)
	old := systemTorCookiePaths
	systemTorCookiePaths = []string{path}
	defer func() { systemTorCookiePaths = old }()
	acn, err := startSystemTor(context.Background(), acnRoot, torDirectory, []string{server.address()})
	if err != nil {
		t.Fatalf("cookie attach failed: %v", err)
	}
	acn.Close()
}
