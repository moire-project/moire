package tor

import (
	"bufio"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestControlAddressesDefaultsToTailsThenLegacyPort(t *testing.T) {
	env := map[string]string{}
	getenv := func(key string) string { return env[key] }

	got, err := ControlAddresses(getenv)
	if err != nil || strings.Join(got, ",") != "127.0.0.1:951,127.0.0.1:9051" {
		t.Fatalf("defaults = %v, %v; want 951 then 9051", got, err)
	}
	env[EnvControlPort] = "9151"
	if got, _ := ControlAddresses(getenv); strings.Join(got, ",") != "127.0.0.1:9151" {
		t.Fatalf("MOIRE_TOR_CONTROL_PORT = %v", got)
	}
	env[EnvControlAddress] = " 10.152.152.10:9051 "
	if got, _ := ControlAddresses(getenv); strings.Join(got, ",") != "10.152.152.10:9051" {
		t.Fatalf("MOIRE_TOR_CONTROL_ADDR must win over the port: %v", got)
	}
	env[EnvControlAddress] = "[::1]:951"
	if got, _ := ControlAddresses(getenv); strings.Join(got, ",") != "[::1]:951" {
		t.Fatalf("IPv6 control address = %v", got)
	}
	for _, bad := range []string{"localhost:951", "tor.example:9051", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "[fe80::1%eth0]:951",
		"127.0.0.1:9051,localhost:951", ",", " , "} {
		env[EnvControlAddress] = bad
		if got, err := ControlAddresses(getenv); err == nil {
			t.Fatalf("%q accepted as %v; host names would need DNS outside Tor", bad, got)
		}
	}
	// An ordered list: a Linux desktop's 9051 first, Tails' 951 as fallback.
	env[EnvControlAddress] = "127.0.0.1:9051, 127.0.0.1:951,127.0.0.1:9051,"
	if got, err := ControlAddresses(getenv); err != nil || strings.Join(got, ",") != "127.0.0.1:9051,127.0.0.1:951" {
		t.Fatalf("address list = %v, %v; want 9051 then 951, deduplicated", got, err)
	}
}

// fakeTor is a scripted control port: it answers each command from replies
// (exact line) or with 510, and can interleave asynchronous events.
type fakeTor struct {
	listener net.Listener
	replies  map[string]string
	before   map[string]string // raw bytes written before the reply
	mu       sync.Mutex
	seen     []string
}

func newFakeTor(t *testing.T, replies map[string]string) *fakeTor {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &fakeTor{listener: listener, replies: replies, before: map[string]string{}}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go server.handle(conn)
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return server
}

func (server *fakeTor) handle(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		server.mu.Lock()
		server.seen = append(server.seen, line)
		reply, ok := server.replies[line]
		prefix := server.before[line]
		server.mu.Unlock()
		if !ok {
			reply = "510 Command filtered\r\n"
		}
		if _, err := io.WriteString(conn, prefix+reply); err != nil {
			return
		}
	}
}

func (server *fakeTor) address() string { return server.listener.Addr().String() }

func closedAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	return address
}

type controlClient struct {
	conn   net.Conn
	reader *bufio.Reader
}

func dialRelay(t *testing.T, relay *Relay) *controlClient {
	t.Helper()
	conn, err := net.Dial("tcp", relay.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return &controlClient{conn: conn, reader: bufio.NewReader(conn)}
}

// reply sends a command and returns the raw reply up to its final line,
// including any asynchronous events that precede it.
func (client *controlClient) reply(t *testing.T, command string) string {
	t.Helper()
	if _, err := io.WriteString(client.conn, command+"\r\n"); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	inData := false
	for {
		line, err := client.reader.ReadString('\n')
		if err != nil {
			t.Fatalf("%s: %v (got %q)", command, err, out.String())
		}
		out.WriteString(line)
		trimmed := strings.TrimRight(line, "\r\n")
		switch {
		case inData:
			inData = trimmed != "."
		case len(trimmed) >= 4 && trimmed[3] == '+':
			inData = true
		case len(trimmed) >= 4 && trimmed[3] == ' ' && !strings.HasPrefix(trimmed, "650"):
			return out.String()
		}
	}
}

func TestRelayUsesFirstReachableControlPort(t *testing.T) {
	tor := newFakeTor(t, map[string]string{"GETINFO version": "250-version=0.4.9.16\r\n250 OK\r\n"})
	// 951 closed (no onion-grater): the relay must fall back to the next port.
	relay, err := NewRelay([]string{closedAddress(t), tor.address()}, DefaultSOCKSAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	client := dialRelay(t, relay)
	if got := client.reply(t, "GETINFO version"); got != "250-version=0.4.9.16\r\n250 OK\r\n" {
		t.Fatalf("reply = %q", got)
	}
	if relay.LastUpstream() != tor.address() {
		t.Fatalf("upstream = %q, want %q", relay.LastUpstream(), tor.address())
	}
}

func TestRelayAnswersFilteredSOCKSQueryWithTailsSOCKSPort(t *testing.T) {
	tor := newFakeTor(t, map[string]string{
		"GETINFO status/bootstrap-phase": "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n",
	})
	relay, err := NewRelay([]string{tor.address()}, DefaultSOCKSAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	client := dialRelay(t, relay)
	if got := client.reply(t, "GETINFO net/listeners/socks"); got != "250-net/listeners/socks=\"127.0.0.1:9050\"\r\n250 OK\r\n" {
		t.Fatalf("filtered SOCKS query = %q", got)
	}
	// Every other refusal reaches Cwtch unchanged: the relay grants nothing.
	for _, command := range []string{"SETEVENTS CIRC", "GETINFO address", "SIGNAL NEWNYM", "getinfo net/listeners/socks extra"} {
		if got := client.reply(t, command); got != "510 Command filtered\r\n" {
			t.Fatalf("%s = %q, want the refusal unchanged", command, got)
		}
	}
	if got := client.reply(t, "GETINFO status/bootstrap-phase"); !strings.Contains(got, "PROGRESS=100") {
		t.Fatalf("bootstrap = %q", got)
	}
	if relay.SOCKSFallbacks() != 1 {
		t.Fatalf("SOCKS fallbacks = %d, want 1", relay.SOCKSFallbacks())
	}
}

func TestRelayKeepsAllowedSOCKSAnswer(t *testing.T) {
	tor := newFakeTor(t, map[string]string{
		"GETINFO net/listeners/socks": "250-net/listeners/socks=\"127.0.0.1:9150\"\r\n250 OK\r\n",
	})
	relay, err := NewRelay([]string{tor.address()}, DefaultSOCKSAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	if got := dialRelay(t, relay).reply(t, "GETINFO net/listeners/socks"); !strings.Contains(got, "9150") {
		t.Fatalf("an allowed answer was rewritten: %q", got)
	}
	if relay.SOCKSFallbacks() != 0 {
		t.Fatal("fallback used although Tor answered")
	}
}

func TestRelayPassesEventsAndMultiLineRepliesInOrder(t *testing.T) {
	tor := newFakeTor(t, map[string]string{
		"GETINFO circuit-status":      "250+circuit-status=\r\n1 BUILT $A~a,$B~b\r\n2 BUILT $C~c\r\n.\r\n250 OK\r\n",
		"GETINFO net/listeners/socks": "510 Command filtered\r\n",
	})
	// An asynchronous event arrives just before the SOCKS reply: it must not
	// be taken for the reply, nor consume the pending SOCKS marker.
	tor.before["GETINFO net/listeners/socks"] = "650 STATUS_CLIENT NOTICE CIRCUIT_ESTABLISHED\r\n"
	relay, err := NewRelay([]string{tor.address()}, DefaultSOCKSAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	client := dialRelay(t, relay)
	if got := client.reply(t, "GETINFO circuit-status"); !strings.HasSuffix(got, ".\r\n250 OK\r\n") || !strings.Contains(got, "2 BUILT") {
		t.Fatalf("multi-line reply = %q", got)
	}
	got := client.reply(t, "GETINFO net/listeners/socks")
	want := "650 STATUS_CLIENT NOTICE CIRCUIT_ESTABLISHED\r\n250-net/listeners/socks=\"127.0.0.1:9050\"\r\n250 OK\r\n"
	if got != want {
		t.Fatalf("event + SOCKS reply = %q, want %q", got, want)
	}
}

func TestRelayFailsClosedWithoutControlPort(t *testing.T) {
	relay, err := NewRelay([]string{closedAddress(t), closedAddress(t)}, DefaultSOCKSAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	client := dialRelay(t, relay)
	_, _ = io.WriteString(client.conn, "GETINFO net/listeners/socks\r\n")
	if line, err := client.reader.ReadString('\n'); err == nil {
		t.Fatalf("relay answered %q without any reachable Tor; the SOCKS fallback must never be offered then", line)
	}
}

func TestRelayCloseDropsActiveConnections(t *testing.T) {
	tor := newFakeTor(t, map[string]string{"GETINFO version": "250-version=x\r\n250 OK\r\n"})
	relay, err := NewRelay([]string{tor.address()}, DefaultSOCKSAddress)
	if err != nil {
		t.Fatal(err)
	}
	client := dialRelay(t, relay)
	client.reply(t, "GETINFO version")
	done := make(chan error, 1)
	go func() { done <- relay.Close() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked on an active connection")
	}
	if _, err := client.reader.ReadString('\n'); err == nil {
		t.Fatal("connection still open after Close")
	}
	if _, err := net.Dial("tcp", relay.listener.Addr().String()); err == nil {
		t.Fatal("relay still accepts connections after Close")
	}
}

func TestRelayRejectsInvalidConfiguration(t *testing.T) {
	if _, err := NewRelay(nil, DefaultSOCKSAddress); err == nil {
		t.Fatal("relay without upstream accepted")
	}
	if _, err := NewRelay([]string{"127.0.0.1:951"}, "localhost:9050"); err == nil {
		t.Fatal("SOCKS host name accepted")
	}
}
