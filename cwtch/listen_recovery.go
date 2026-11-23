package cwtch

import (
	"crypto/sha3"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"cwtch.im/cwtch/event"
)

// Onion listeners after a lost Tor control connection.
//
// When the control connection drops (onion-grater or Tor restarted), Cwtch's
// ACN reports progress 0 and closes every local onion listener, and the
// Cwtch app shuts down every peer engine. Whether the peer's "listening"
// flag is cleared depends on timing (only a listener that fails while its
// engine is still running clears it), so after progress returns to 100 the
// app's Listen() sometimes does nothing and the contact sub-profile stays
// unreachable until MOIRÉ restarts.
//
// Two listen attempts must never overlap on one engine: Cwtch's transport
// (tapir BaseOnionService.Listen) stores the failed attempt's nil listener
// over the working one, whose accept loop then dereferences nil. So MOIRÉ
// only steps in for a sub-profile whose local onion port has stayed closed
// for relistenDownTicks consecutive watchdog ticks while Tor is online (no
// listen can be in progress then: the port is bound first), and it goes
// through Cwtch's own Listen(), whose flag lets only one caller start the
// engine's listener: one tick clears the stale flag (ProtocolEngineStopped,
// exactly what the engine itself publishes), the next calls Listen().

// listenRecoveryWindow is how long after Tor comes back the listeners are
// checked.
const listenRecoveryWindow = 2 * time.Minute

// relistenDownTicks consecutive closed-port observations (watchdog ticks,
// 5 s apart) before MOIRÉ steps in.
const relistenDownTicks = 2

// relistenState tracks one sub-profile during the recovery window.
type relistenState struct {
	downTicks int
	flagReset bool
}

// onionListenerPort is the local port Cwtch's ACN uses for onion (see
// connectivity/tor torProvider.Listen, which derives it from the onion
// string the same way).
func onionListenerPort(onion string) int {
	seed := sha3.New224().Sum([]byte(onion))
	port := int(seed[0]) + (int(seed[1]) << 8)
	if port < 1024 {
		port += 1024
	}
	if strings.ToLower(os.Getenv("CWTCH_RESTRICT_PORTS")) == "true" {
		port = 15000 + (port % 378)
	}
	return port
}

// listenerUp reports whether something accepts connections on the port.
var listenerUp = func(port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// restoreListeners runs one recovery step for every sub-profile and returns
// the onions for which Listen() was called. states persists between calls
// (one recovery window). Called by the Tor watchdog only, while Tor is
// online (it never takes core.mu; core.app is fixed while the watchdog
// runs).
func (core *officialCore) restoreListeners(states map[string]*relistenState) []string {
	app := core.app
	if app == nil {
		return nil
	}
	core.meshMu.Lock()
	var onions []string
	if core.mesh != nil {
		for onion := range core.mesh.subs {
			onions = append(onions, onion)
		}
	}
	core.meshMu.Unlock()
	var relistened []string
	for _, onion := range onions {
		if listenerUp(onionListenerPort(onion)) {
			delete(states, onion)
			continue
		}
		state := states[onion]
		if state == nil {
			state = &relistenState{}
			states[onion] = state
		}
		state.downTicks++
		if state.downTicks < relistenDownTicks {
			continue
		}
		bus, profile := app.GetEventBus(onion), app.GetPeer(onion)
		if bus == nil || profile == nil {
			delete(states, onion)
			continue
		}
		if !state.flagReset {
			bus.Publish(event.NewEvent(event.ProtocolEngineStopped, map[event.Field]string{
				event.Identity: onion,
				event.Error:    "listener lost while the Tor control connection was down",
			}))
			state.flagReset = true
			continue
		}
		app.ActivatePeerEngine(onion)
		profile.Listen()
		relistened = append(relistened, onion)
		delete(states, onion) // observed afresh from the next tick
	}
	return relistened
}
