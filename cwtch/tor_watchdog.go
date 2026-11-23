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
	// acnHung is the watchdog's own status for a query that did not answer
	// within torStatusTimeout.
	acnHung = -3
)

// torStatusTimeout bounds one status query. On Tails, onion-grater keeps a
// query waiting while Tor itself restarts (it reconnects to Tor before
// answering): Tor then counts as down, without blocking the watchdog. A
// variable for tests.
var torStatusTimeout = 15 * time.Second

type torStatus struct {
	progress int
	summary  string
}

// queryTorStatus asks the ACN for its bootstrap status, waiting at most
// torStatusTimeout. A query that times out stays in flight (inflight) and
// is waited for again on the next call, so at most one ever runs.
func queryTorStatus(ctx context.Context, acn connectivity.ACN, inflight *chan torStatus) (status torStatus, hung bool) {
	if *inflight == nil {
		answer := make(chan torStatus, 1)
		*inflight = answer
		go func() {
			progress, summary := acn.GetBootstrapStatus()
			answer <- torStatus{progress, summary}
		}()
	}
	timer := time.NewTimer(torStatusTimeout)
	defer timer.Stop()
	select {
	case status = <-*inflight:
		*inflight = nil
		return status, false
	case <-timer.C:
		return torStatus{acnHung, "the Tor control port does not answer"}, true
	case <-ctx.Done():
		return torStatus{acnHung, "stopping"}, false
	}
}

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
	// After an outage, onion listeners are re-checked until this time
	// (listen_recovery.go).
	var relistenUntil time.Time
	relisten := map[string]*relistenState{}
	var inflight chan torStatus
	// hungDuringOutage: the control port stopped answering while Tor was
	// down, i.e. onion-grater waited for a restarting Tor. The control
	// connection survived, but a restarted Tor has lost every onion service.
	hungDuringOutage := false
	for {
		status, hung := queryTorStatus(ctx, acn, &inflight)
		progress, summary := status.progress, status.summary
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
		if hung {
			hungDuringOutage = true
		}
		if !online {
			clear(relisten) // start counting afresh after the outage
			core.noteTorOutage()
		}
		if online && wasOffline && known {
			relistenUntil = time.Now().Add(listenRecoveryWindow)
			if hungDuringOutage {
				// Re-attach: Cwtch closes its listeners (DEL_ONION) and the
				// recovery above re-creates them with ADD_ONION.
				acn.Restart()
				lastRestart = time.Now()
				hungDuringOutage = false
			}
		}
		known = true
		if online {
			downTicks = 0
			if time.Now().Before(relistenUntil) {
				core.restoreListeners(relisten)
			}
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
