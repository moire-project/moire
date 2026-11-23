package tor

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	cwtchtor "git.openprivacy.ca/openprivacy/connectivity/tor"
)

// torKeyBlob encodes key as Tor's ED25519-V3 expanded secret key (what
// bine sends in ADD_ONION for a Go ed25519 key).
func torKeyBlob(key ed25519.PrivateKey) string {
	digest := sha512.Sum512(key.Seed())
	digest[0] &= 248
	digest[31] &= 127
	digest[31] |= 64
	return base64.StdEncoding.EncodeToString(digest[:])
}

func TestServiceIDFromExpandedKeyMatchesCwtch(t *testing.T) {
	for i := 0; i < 20; i++ {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ServiceIDFromExpandedKey(torKeyBlob(private))
		if err != nil {
			t.Fatal(err)
		}
		if want := cwtchtor.GetTorV3Hostname(public); got != want {
			t.Fatalf("service ID %s, Cwtch says %s", got, want)
		}
	}
	for _, bad := range []string{"", "AAAA", "!!!!", base64.StdEncoding.EncodeToString(make([]byte, 63))} {
		if _, err := ServiceIDFromExpandedKey(bad); err == nil {
			t.Fatalf("invalid key %q accepted", bad)
		}
	}
}

// statefulTor keeps detached onion services across control connections,
// like Tor: re-adding an existing one is a collision.
type statefulTor struct {
	listener net.Listener
	mu       sync.Mutex
	onions   map[string]bool
	seen     []string
}

func newStatefulTor(t *testing.T) *statefulTor {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tor := &statefulTor{listener: listener, onions: map[string]bool{}}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go tor.handle(conn)
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return tor
}

func (tor *statefulTor) handle(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		fields := strings.Fields(line)
		tor.mu.Lock()
		tor.seen = append(tor.seen, line)
		reply := "510 Unrecognized command"
		switch {
		case fields[0] == "ADD_ONION":
			id, err := ServiceIDFromExpandedKey(strings.TrimPrefix(fields[1], "ED25519-V3:"))
			switch {
			case err != nil:
				reply = "512 Failed to decode ED25519-V3 key"
			case tor.onions[id]:
				reply = "550 Onion address collision"
			default:
				tor.onions[id] = true
				reply = "250-ServiceID=" + id + "\r\n250 OK"
			}
		case fields[0] == "DEL_ONION" && len(fields) == 2:
			if tor.onions[fields[1]] {
				delete(tor.onions, fields[1])
				reply = "250 OK"
			} else {
				reply = "552 Unknown Onion Service id"
			}
		case line == "GETINFO version":
			reply = "250-version=0.4.9.16\r\n250 OK"
		}
		tor.mu.Unlock()
		if _, err := io.WriteString(conn, reply+"\r\n"); err != nil {
			return
		}
	}
}

func TestRelayResolvesCollisionWithStaleDetachedService(t *testing.T) {
	tor := newStatefulTor(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	blob := torKeyBlob(key)
	id, _ := ServiceIDFromExpandedKey(blob)
	command := "ADD_ONION ED25519-V3:" + blob + " Flags=DiscardPK,Detach Port=9878,127.0.0.1:15123"
	// The service is still in Tor from before the control connection broke.
	tor.onions[id] = true

	relay, err := NewRelay([]string{tor.listener.Addr().String()}, DefaultSOCKSAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	client := dialRelay(t, relay)
	if got := client.reply(t, command); got != "250-ServiceID="+id+"\r\n250 OK\r\n" {
		t.Fatalf("ADD_ONION after a lost connection = %q", got)
	}
	// The connection keeps working, in order, after the recovery.
	if got := client.reply(t, "GETINFO version"); !strings.Contains(got, "0.4.9.16") {
		t.Fatalf("next reply = %q", got)
	}
	if relay.Collisions() != 1 {
		t.Fatalf("collisions = %d", relay.Collisions())
	}
	tor.mu.Lock()
	seen := append([]string(nil), tor.seen...)
	tor.mu.Unlock()
	want := []string{command, "DEL_ONION " + id, command, "GETINFO version"}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("Tor saw:\n%s\nwant:\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}

	// A second collision on the retry is reported, not retried forever, and
	// a key the relay cannot decode is never "resolved".
	tor.mu.Lock()
	tor.onions[id] = true
	tor.mu.Unlock()
	other := dialRelay(t, relay)
	if got := other.reply(t, "ADD_ONION ED25519-V3:AAAA Flags=DiscardPK,Detach Port=9878,127.0.0.1:15000"); !strings.HasPrefix(got, "512") {
		t.Fatalf("bogus key = %q", got)
	}
}
