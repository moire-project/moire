package cwtch

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"git.openprivacy.ca/openprivacy/connectivity"
	moiretor "moire/internal/tor"
)

// hangingACN answers once, then hangs (onion-grater waiting for a restarting
// Tor) until released, then answers 100 again.
type hangingACN struct {
	connectivity.ACN
	mu       sync.Mutex
	calls    int
	release  chan struct{}
	restarts int
}

func (acn *hangingACN) GetBootstrapStatus() (int, string) {
	acn.mu.Lock()
	acn.calls++
	call := acn.calls
	acn.mu.Unlock()
	if call == 2 {
		<-acn.release
	}
	return 100, "Done"
}

func (acn *hangingACN) Restart() {
	acn.mu.Lock()
	acn.restarts++
	acn.mu.Unlock()
}

func TestTorWatchdogTreatsHungControlPortAsDownAndReattaches(t *testing.T) {
	previous := torStatusTimeout
	torStatusTimeout = 20 * time.Millisecond
	defer func() { torStatusTimeout = previous }()

	core := &officialCore{events: make(chan Event, 64)}
	acn := &hangingACN{release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); core.runTorWatchdog(ctx, acn, 5*time.Millisecond) }()

	next := func() string {
		t.Helper()
		for {
			select {
			case event := <-core.events:
				if event.Type == "tor_status" {
					return event.State
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no tor_status event")
			}
		}
	}
	if state := next(); state != "online" {
		t.Fatalf("first state %s", state)
	}
	if state := next(); state != "offline" {
		t.Fatalf("a hung control port was not reported offline: %s", state)
	}
	if !core.torOffline.Load() {
		t.Fatal("messages would not be queued while the control port hangs")
	}
	time.Sleep(100 * time.Millisecond) // several ticks while hung: one query only
	acn.mu.Lock()
	callsWhileHung := acn.calls
	acn.mu.Unlock()
	if callsWhileHung != 2 {
		t.Fatalf("%d status queries while hung, want 2 (no pile-up)", callsWhileHung)
	}
	close(acn.release)
	if state := next(); state != "online" {
		t.Fatalf("state after release %s", state)
	}
	cancel()
	<-done
	acn.mu.Lock()
	defer acn.mu.Unlock()
	if acn.restarts != 1 {
		t.Fatalf("restarts = %d, want 1 re-attach after the hang", acn.restarts)
	}
}

// closingACN's Close sends a DEL_ONION through the relay and waits for the
// answer, like Cwtch closing its listeners.
type closingACN struct {
	connectivity.ACN
	port int
}

func (acn closingACN) Close() {
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(acn.port)))
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("DEL_ONION " + strings.Repeat("a", 56) + "\r\n"))
	_, _ = bufio.NewReader(conn).ReadString('\n')
}

func TestRelayedACNCloseNeverHangsOnASilentControlPort(t *testing.T) {
	previous := relayCloseGrace
	relayCloseGrace = 100 * time.Millisecond
	defer func() { relayCloseGrace = previous }()

	// A control port that accepts commands and never answers.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = bufio.NewReader(conn).ReadString(0) }()
		}
	}()
	relay, err := moiretor.NewRelay([]string{silent.Addr().String()}, moiretor.DefaultSOCKSAddress)
	if err != nil {
		t.Fatal(err)
	}
	acn := relayedACN{ACN: closingACN{port: relay.Port()}, relay: relay}
	start := time.Now()
	acn.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Close took %v with a silent control port", elapsed)
	}
	if _, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(relay.Port()))); err == nil {
		t.Fatal("relay still open after Close")
	}
}
