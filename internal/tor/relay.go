package tor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Relay is a local Tor control-port relay for Cwtch in system-Tor mode.
//
// Cwtch's Tor library only dials 127.0.0.1:<port> and aborts if
// GETINFO net/listeners/socks fails. On Tails, onion-grater may filter that
// query (510 Command filtered), and its port (951) differs from 9051. The
// relay listens on an ephemeral loopback port inside moire-bridge, opens a
// fresh upstream connection for every Cwtch connection (trying each control
// address in order), and forwards both directions unchanged, except that a
// refused GETINFO net/listeners/socks is answered with the fixed SOCKS
// address. Because the upstream socket belongs to moire-bridge itself,
// onion-grater still identifies the client as the moire-bridge executable.
//
// The relay never opens any other connection; when no upstream is reachable
// the Cwtch connection is closed (fail-closed).
type Relay struct {
	listener    net.Listener
	upstreams   []string
	socks       string
	dialTimeout time.Duration

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup

	socksFallbacks atomic.Int64
	collisions     atomic.Int64
	lastUpstream   atomic.Value // string
}

// pendingReply describes the command whose reply is expected next.
type pendingReply struct {
	socks bool
	// addOnion is the ADD_ONION line (with its key) and serviceID the onion
	// that key yields; done is closed once Cwtch has its reply.
	addOnion  string
	serviceID string
	done      chan struct{}
	retried   bool
	// internal marks a command the relay sent itself: its reply is dropped.
	internal bool
}

// maxControlLine bounds one control-protocol line (Tor's own limit for
// commands is far smaller; replies such as circuit-status are line based).
const maxControlLine = 1 << 20

// pendingCapacity bounds commands in flight on one connection.
const pendingCapacity = 4096

// NewRelay starts a relay to the first reachable of upstreams. socks is the
// SOCKS address reported when GETINFO net/listeners/socks is refused.
func NewRelay(upstreams []string, socks string) (*Relay, error) {
	if len(upstreams) == 0 {
		return nil, errors.New("no Tor control address configured")
	}
	if _, err := ParseControlAddress(socks); err != nil {
		return nil, fmt.Errorf("invalid SOCKS address: %w", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen for the Tor control relay: %w", err)
	}
	relay := &Relay{
		listener:    listener,
		upstreams:   append([]string(nil), upstreams...),
		socks:       socks,
		dialTimeout: 10 * time.Second,
		conns:       map[net.Conn]struct{}{},
	}
	relay.wg.Add(1)
	go relay.serve()
	return relay, nil
}

// Port is the loopback port Cwtch should use as its control port.
func (relay *Relay) Port() int { return relay.listener.Addr().(*net.TCPAddr).Port }

// SOCKSFallbacks counts refused SOCKS lookups answered by the relay.
func (relay *Relay) SOCKSFallbacks() int64 { return relay.socksFallbacks.Load() }

// Collisions counts ADD_ONION collisions resolved by the relay.
func (relay *Relay) Collisions() int64 { return relay.collisions.Load() }

// LastUpstream is the control address used by the latest connection.
func (relay *Relay) LastUpstream() string {
	address, _ := relay.lastUpstream.Load().(string)
	return address
}

// Close stops the relay and closes every relayed connection.
func (relay *Relay) Close() error {
	relay.mu.Lock()
	if relay.closed {
		relay.mu.Unlock()
		return nil
	}
	relay.closed = true
	err := relay.listener.Close()
	for conn := range relay.conns {
		_ = conn.Close()
	}
	relay.mu.Unlock()
	relay.wg.Wait()
	return err
}

func (relay *Relay) track(conns ...net.Conn) bool {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if relay.closed {
		return false
	}
	for _, conn := range conns {
		relay.conns[conn] = struct{}{}
	}
	return true
}

func (relay *Relay) untrack(conns ...net.Conn) {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	for _, conn := range conns {
		delete(relay.conns, conn)
	}
}

func (relay *Relay) serve() {
	defer relay.wg.Done()
	for {
		client, err := relay.listener.Accept()
		if err != nil {
			return
		}
		relay.wg.Add(1)
		go func() {
			defer relay.wg.Done()
			relay.handle(client)
		}()
	}
}

// DialFirst connects to the first reachable address, in order.
func DialFirst(ctx context.Context, addresses []string, timeout time.Duration) (net.Conn, string, error) {
	dialer := net.Dialer{Timeout: timeout}
	var failures []string
	for _, address := range addresses {
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err == nil {
			return conn, address, nil
		}
		failures = append(failures, fmt.Sprintf("%s: %v", address, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, "", fmt.Errorf("no Tor control port reachable (%s)", strings.Join(failures, "; "))
}

func (relay *Relay) handle(client net.Conn) {
	upstream, address, err := DialFirst(context.Background(), relay.upstreams, relay.dialTimeout)
	if err != nil {
		_ = client.Close()
		return
	}
	relay.lastUpstream.Store(address)
	if !relay.track(client, upstream) {
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	defer relay.untrack(client, upstream)
	session := &relaySession{
		relay:    relay,
		client:   client,
		upstream: upstream,
		pending:  make(chan pendingReply, pendingCapacity),
		stop:     make(chan struct{}),
	}
	var once sync.Once
	shutdown := func() {
		once.Do(func() {
			close(session.stop)
			_ = client.Close()
			_ = upstream.Close()
		})
	}
	var pumps sync.WaitGroup
	pumps.Add(2)
	go func() {
		defer pumps.Done()
		defer shutdown()
		_ = session.forwardCommands()
	}()
	go func() {
		defer pumps.Done()
		defer shutdown()
		_ = session.forwardReplies()
	}()
	pumps.Wait()
}

// relaySession is one Cwtch connection and its upstream control connection.
type relaySession struct {
	relay            *Relay
	client, upstream net.Conn
	pending          chan pendingReply
	stop             chan struct{}
	// writeMu keeps "queue the expected reply, then write the command"
	// atomic, so the queue order is the order of the commands on the wire.
	writeMu sync.Mutex
}

// send queues entry and writes data upstream, atomically.
func (session *relaySession) send(entry pendingReply, data string) error {
	session.writeMu.Lock()
	defer session.writeMu.Unlock()
	select {
	case session.pending <- entry:
	case <-session.stop:
		return net.ErrClosed
	}
	_, err := session.upstream.Write([]byte(data))
	return err
}

// addOnionServiceID returns the onion an "ADD_ONION ED25519-V3:<key> ..."
// command would publish.
func addOnionServiceID(line string) (string, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "ADD_ONION") {
		return "", false
	}
	blob, ok := strings.CutPrefix(fields[1], "ED25519-V3:")
	if !ok {
		return "", false
	}
	id, err := ServiceIDFromExpandedKey(blob)
	return id, err == nil
}

// readLine reads one CRLF/LF terminated line, bounded by maxControlLine.
func readLine(reader *bufio.Reader) (string, error) {
	var line []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > maxControlLine {
			return "", errors.New("control line too long")
		}
		if err == nil {
			return string(line), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
}

func isSOCKSQuery(line string) bool {
	fields := strings.Fields(line)
	return len(fields) == 2 && strings.EqualFold(fields[0], "GETINFO") && fields[1] == "net/listeners/socks"
}

// forwardCommands copies commands from Cwtch to Tor, queueing for each the
// handling its reply needs (before writing it, so it precedes the reply).
// After an ADD_ONION with a key, further commands wait until Cwtch has its
// reply: the relay may have to resolve a collision first.
func (session *relaySession) forwardCommands() error {
	reader := bufio.NewReader(session.client)
	for {
		line, err := readLine(reader)
		if err != nil {
			return err
		}
		if strings.TrimSpace(line) == "" {
			// onion-grater ignores blank lines and sends no reply.
			continue
		}
		data := line
		if strings.HasPrefix(line, "+") {
			// Multi-line command: data lines up to a lone ".".
			for {
				more, err := readLine(reader)
				if err != nil {
					return err
				}
				data += more
				if strings.TrimRight(more, "\r\n") == "." {
					break
				}
			}
		}
		entry := pendingReply{socks: isSOCKSQuery(line)}
		if id, ok := addOnionServiceID(line); ok {
			entry.addOnion, entry.serviceID, entry.done = line, id, make(chan struct{})
		}
		if err := session.send(entry, data); err != nil {
			return err
		}
		if entry.done != nil {
			select {
			case <-entry.done:
			case <-session.stop:
				return net.ErrClosed
			}
		}
	}
}

// isCollision reports Tor's "550 Onion address collision".
func isCollision(code, reply string) bool {
	return code == "550" && strings.Contains(strings.ToLower(reply), "collision")
}

// forwardReplies copies Tor's replies to Cwtch. Asynchronous events (650)
// pass through; each synchronous reply is matched to its command.
//
// ADD_ONION collision: Cwtch adds its onion services with Flags=Detach, so
// they outlive the control connection. If that connection was lost, the
// DEL_ONION Cwtch sent while closing its listeners never reached Tor, and
// re-adding the same key after the reconnect fails with "550 Onion address
// collision". The relay then removes the stale service (DEL_ONION of the
// service ID derived from the key, which only the key holder can know) and
// retries the ADD_ONION once; Cwtch sees only the retry's reply.
func (session *relaySession) forwardReplies() error {
	relay := session.relay
	reader := bufio.NewReader(session.upstream)
	for {
		var reply strings.Builder
		code := ""
		for {
			line, err := readLine(reader)
			if err != nil {
				return err
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if len(trimmed) < 4 {
				return fmt.Errorf("malformed Tor control reply %q", trimmed)
			}
			code = trimmed[:3]
			reply.WriteString(line)
			separator := trimmed[3]
			if separator == '+' {
				for {
					data, err := readLine(reader)
					if err != nil {
						return err
					}
					reply.WriteString(data)
					if strings.TrimRight(data, "\r\n") == "." {
						break
					}
				}
				continue
			}
			if separator == ' ' {
				break
			}
			if separator != '-' {
				return fmt.Errorf("malformed Tor control reply %q", trimmed)
			}
		}
		out := reply.String()
		var entry pendingReply
		if code != "650" {
			select {
			case entry = <-session.pending:
			default:
			}
			if entry.internal {
				continue
			}
			if entry.addOnion != "" && !entry.retried && isCollision(code, out) {
				relay.collisions.Add(1)
				if err := session.send(pendingReply{internal: true}, "DEL_ONION "+entry.serviceID+"\r\n"); err != nil {
					return err
				}
				entry.retried = true
				if err := session.send(entry, entry.addOnion); err != nil {
					return err
				}
				continue
			}
			// 510: filtered by onion-grater; 552: unknown key.
			if entry.socks && (code == "510" || code == "552") {
				relay.socksFallbacks.Add(1)
				out = "250-net/listeners/socks=\"" + relay.socks + "\"\r\n250 OK\r\n"
			}
		}
		if _, err := session.client.Write([]byte(out)); err != nil {
			return err
		}
		if entry.done != nil {
			close(entry.done)
		}
	}
}
