package cwtch

import (
	"testing"
	"time"

	"cwtch.im/cwtch/peer"
	"cwtch.im/cwtch/protocol/connections"
)

type statePeer struct {
	peer.CwtchPeer
	state connections.ConnectionState
}

func (p statePeer) GetPeerState(string) connections.ConnectionState { return p.state }

// Envelopes are held back on a freshly authenticated Cwtch connection until
// Cwtch has negotiated its compact packet format (else a 6144-byte envelope
// exceeds tapir's frame and is silently dropped).
func TestEnvelopesWaitForCwtchVersionNegotiation(t *testing.T) {
	core := &officialCore{mesh: &meshState{authedAt: map[int]time.Time{}}}
	contact := &vaultContact{ID: 7, Peer: "peer"}
	authed := &subProfile{peer: statePeer{state: connections.AUTHENTICATED}}

	core.mesh.authedAt[7] = time.Now()
	if core.reachable(authed, contact) {
		t.Fatal("envelopes allowed right after authentication")
	}
	if !core.connected(authed, contact) {
		t.Fatal("a settling connection counted as down (Cwtch would be asked to redial)")
	}
	core.mesh.authedAt[7] = time.Now().Add(-cwtchVersionSettle - time.Second)
	if !core.reachable(authed, contact) {
		t.Fatal("settled connection not reachable")
	}
	delete(core.mesh.authedAt, 7) // authenticated before MOIRÉ watched it
	if !core.reachable(authed, contact) {
		t.Fatal("connection without a recorded start not reachable")
	}
	for _, state := range []connections.ConnectionState{connections.DISCONNECTED, connections.CONNECTING, connections.CONNECTED, connections.FAILED} {
		sp := &subProfile{peer: statePeer{state: state}}
		if core.reachable(sp, contact) || core.connected(sp, contact) {
			t.Fatalf("state %v counted as reachable", state)
		}
	}
	if core.reachable(authed, &vaultContact{ID: 8}) {
		t.Fatal("contact without a peer address reachable")
	}

	// After a Tor outage Cwtch still reports the dead connection as
	// authenticated: only a new authentication counts.
	core.mesh.authedAt[7] = time.Now().Add(-time.Minute)
	core.mesh.outageAt = time.Now().Add(-30 * time.Second)
	if core.reachable(authed, contact) {
		t.Fatal("stale pre-outage authentication counted as reachable")
	}
	delete(core.mesh.authedAt, 7)
	if core.reachable(authed, contact) {
		t.Fatal("unseen authentication after an outage counted as reachable")
	}
	core.mesh.authedAt[7] = time.Now().Add(-20 * time.Second) // after the outage, settled
	if !core.reachable(authed, contact) {
		t.Fatal("fresh settled authentication after the outage not reachable")
	}
}
