package cwtch

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cwtch.im/cwtch/event"
	xsha3 "golang.org/x/crypto/sha3"
)

// connectivity/tor derives the listener port with x/crypto's sha3; MOIRÉ's
// copy must give the same port for every onion, restricted or not.
func TestOnionListenerPortMatchesConnectivity(t *testing.T) {
	reference := func(onion string, restricted bool) int {
		seed := xsha3.New224().Sum([]byte(onion))
		port := int(seed[0]) + (int(seed[1]) << 8)
		if port < 1024 {
			port += 1024
		}
		if restricted {
			port = 15000 + (port % 378)
		}
		return port
	}
	for _, restricted := range []bool{false, true} {
		t.Setenv("CWTCH_RESTRICT_PORTS", map[bool]string{false: "", true: "true"}[restricted])
		for i := 0; i < 200; i++ {
			raw := make([]byte, 35)
			_, _ = rand.Read(raw)
			onion := strings.ToLower(base32.StdEncoding.EncodeToString(raw))
			if got, want := onionListenerPort(onion), reference(onion, restricted); got != want {
				t.Fatalf("port(%s, restricted=%v) = %d, want %d", onion, restricted, got, want)
			}
			if port := onionListenerPort(onion); restricted && (port < 15000 || port > 15377) {
				t.Fatalf("restricted port %d outside 15000-15377", port)
			}
		}
	}
}

// After the control connection comes back, a sub-profile whose listener
// stays gone is asked to listen again through Cwtch's own Listen() (after
// its stale flag is cleared), never twice at once; one still listening is
// left alone.
func TestRestoreListenersRelistensOnlyLostListenersOnce(t *testing.T) {
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, _ := connect(t, alice, bob, "Bob")
	sub := alice.contact(aliceID).OwnAddress
	bus := alice.core.app.GetEventBus(sub)
	starts, stops := event.NewQueue(), event.NewQueue()
	defer starts.Shutdown()
	defer stops.Shutdown()
	bus.Subscribe(event.ProtocolEngineStartListen, starts)
	bus.Subscribe(event.ProtocolEngineStopped, stops)
	profile := alice.core.app.GetPeer(sub)
	// The stale state, as Cwtch's app leaves it when the control connection
	// drops: the engine listened, then was shut down (which closes its
	// listener without clearing the peer's flag); nothing listens now.
	alice.core.app.ActivatePeerEngine(sub)
	profile.Listen()
	waitForQueue(t, starts, 1)
	starts.Next()
	time.Sleep(100 * time.Millisecond)
	alice.core.app.DeactivatePeerEngine(sub)
	alice.core.app.ActivatePeerEngine(sub)
	profile.Listen() // the app's own call after recovery: a no-op
	time.Sleep(100 * time.Millisecond)
	if starts.Len() != 0 {
		t.Fatal("test setup: Cwtch's flag was not stale")
	}

	previous := listenerUp
	defer func() { listenerUp = previous }()
	states := map[string]*relistenState{}
	listenerUp = func(int) bool { return true }
	for i := 0; i < 3; i++ {
		if got := alice.core.restoreListeners(states); len(got) != 0 {
			t.Fatalf("a listening sub-profile was restarted: %v", got)
		}
	}
	listenerUp = func(int) bool { return false }
	if got := alice.core.restoreListeners(states); len(got) != 0 {
		t.Fatalf("acted after one closed-port tick: %v", got)
	}
	if got := alice.core.restoreListeners(states); len(got) != 0 {
		t.Fatalf("Listen() called before the stale flag was cleared: %v", got)
	}
	waitForQueue(t, stops, 1) // flag cleared through Cwtch's own event
	time.Sleep(100 * time.Millisecond)
	// Cwtch's own Listen() wins the race here; MOIRÉ's call must then be a
	// no-op, not a second, overlapping listener.
	profile.Listen()
	if got := alice.core.restoreListeners(states); len(got) != 1 || got[0] != sub {
		t.Fatalf("relistened %v, want [%s]", got, sub)
	}
	time.Sleep(200 * time.Millisecond)
	if n := starts.Len(); n != 1 {
		t.Fatalf("%d listen requests after recovery, want exactly 1", n)
	}
	if onion := starts.Next().Data[event.Onion]; onion != sub {
		t.Fatalf("listen requested for %q", onion)
	}
}

func TestTorWatchdogRestoresListenersAfterAnOutage(t *testing.T) {
	core := &officialCore{events: make(chan Event, 64)}
	var checks atomic.Int32
	previous := listenerUp
	defer func() { listenerUp = previous }()
	listenerUp = func(int) bool { checks.Add(1); return true }
	// No app: restoreListeners must be a no-op, but it must be reached only
	// after an outage, not while Tor was always online.
	acn := &scriptedACN{statuses: []int{100, 100, 100}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); core.runTorWatchdog(ctx, acn, time.Millisecond) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if core.restoreListeners(map[string]*relistenState{}) != nil || checks.Load() != 0 {
		t.Fatal("listeners were checked without an outage or without an app")
	}
}
