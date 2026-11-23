package cwtch

import (
	"context"
	"time"

	"git.openprivacy.ca/openprivacy/connectivity"
)

// Tor watchdog: polls the ACN's bootstrap status in the background (never on
// a request path, so a hung control port cannot freeze the UI), reports
// online/offline transitions to the UI, holds real messages in the outbox
// while the circuit is down, flushes them when it is back, and asks the ACN
// to reconnect when the control connection itself is lost.

const (
	torWatchdogInterval = 5 * time.Second
	// torDownRestartTicks consecutive "Tor down" observations (the control
	// connection is gone) trigger a reconnect; torRestartCooldown spaces them.
	torDownRestartTicks = 3
	torRestartCooldown  = 30 * time.Second
	// acnTorDown is the ACN's "no Tor / control connection lost" status.
	acnTorDown = -2
	// torWatchdogStopTimeout bounds how long stopping waits for a status
	// query in flight.
	torWatchdogStopTimeout = 3 * time.Second
)

// startTorWatchdogLocked starts the watchdog for the current ACN. Caller
// holds core.mu.
func (core *officialCore) startTorWatchdogLocked() {
	if core.watchdogCancel != nil || core.acn == nil {
		return
	}
	acn := core.acn
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	core.watchdogCancel = cancel
	core.watchdogDone = done
	go func() {
		defer close(done)
		core.runTorWatchdog(ctx, acn, torWatchdogInterval)
	}()
}

// stopTorWatchdogLocked stops the watchdog and waits for it. The watchdog
// never takes core.mu, so this cannot deadlock. Caller holds core.mu.
func (core *officialCore) stopTorWatchdogLocked() {
	if core.watchdogCancel == nil {
		return
	}
	core.watchdogCancel()
	// A status query blocked on a hung control port must not block
	// shutdown, Nuke Mode or Duress; the goroutine exits once it returns.
	select {
	case <-core.watchdogDone:
	case <-time.After(torWatchdogStopTimeout):
	}
	// A late watchdog finishes its current report before the event channel
	// can be closed, and sees the cancellation before the next one.
	core.watchdogMu.Lock()
	core.watchdogMu.Unlock() //nolint:staticcheck // used as a barrier
	core.watchdogCancel = nil
	core.watchdogDone = nil
}

func (core *officialCore) runTorWatchdog(ctx context.Context, acn connectivity.ACN, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	downTicks := 0
	lastRestart := time.Time{}
	known := false
	for {
		progress, summary := acn.GetBootstrapStatus()
		core.watchdogMu.Lock()
		if ctx.Err() != nil {
			core.watchdogMu.Unlock()
			return
		}
		online := progress == 100
		wasOffline := core.torOffline.Swap(!online)
		switch {
		case online && (wasOffline || !known):
			core.notify(Event{Type: "tor_status", State: "online"})
		case !online && (!wasOffline || !known):
			core.notify(Event{Type: "tor_status", State: "offline", Error: summary})
		}
		known = true
		if online {
			downTicks = 0
			core.flushOutboxes()
		} else if progress == acnTorDown {
			downTicks++
			if downTicks >= torDownRestartTicks && time.Since(lastRestart) >= torRestartCooldown {
				// Bundled Tor is restarted; in system-Tor mode the ACN only
				// re-attaches to the control port (it never starts Tor).
				acn.Restart()
				lastRestart = time.Now()
				downTicks = 0
			}
		}
		core.watchdogMu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
