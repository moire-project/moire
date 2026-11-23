package cwtch

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"moire/internal/moireproto"
)

func newInvitedVault(t *testing.T) (*vault, []byte) {
	t.Helper()
	invitation, err := moireproto.NewInvitation(strings.Repeat("a", 56))
	if err != nil {
		t.Fatal(err)
	}
	v := newVault()
	v.add(vaultContact{SubProfile: "sub-a", Role: roleInviter, State: stateInvited, Token: invitation.Token})
	return v, invitation.Token
}

func TestVaultInvitationIsConsumedExactlyOnce(t *testing.T) {
	v, token := newInvitedVault(t)

	if _, _, err := v.claim("sub-a", "mallory", make([]byte, len(token))); !errors.Is(err, errInvitationToken) {
		t.Fatalf("wrong token = %v, want errInvitationToken", err)
	}
	contact, claimed, err := v.claim("sub-a", "bob", token)
	if err != nil || !claimed || contact.Peer != "bob" || contact.State != stateActive {
		t.Fatalf("first claim = %+v, %v, %v", contact, claimed, err)
	}
	// The same peer re-sending its hello is idempotent ...
	if again, claimed, err := v.claim("sub-a", "bob", token); err != nil || claimed || again.ID != contact.ID {
		t.Fatalf("repeat claim by the same peer = %v, %v", claimed, err)
	}
	// ... but nobody else can ever use the invitation again, even with the token.
	if _, _, err := v.claim("sub-a", "carol", token); !errors.Is(err, errInvitationUsed) {
		t.Fatalf("second peer claim = %v, want errInvitationUsed", err)
	}
	if _, _, err := v.claim("sub-unknown", "carol", token); !errors.Is(err, errUnknownContact) {
		t.Fatalf("unknown invitation = %v", err)
	}
}

func TestVaultConcurrentClaimsHaveOneWinner(t *testing.T) {
	v, token := newInvitedVault(t)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(peer string) {
			defer wg.Done()
			if _, claimed, err := v.claim("sub-a", peer, token); err == nil && claimed {
				winners.Add(1)
			}
			_ = v.list()
			_, _ = v.encode()
		}("peer-" + string(rune('a'+i)))
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("%d peers claimed one invitation, want exactly 1", winners.Load())
	}
}

func TestVaultEncodeRoundTripAndRemove(t *testing.T) {
	v, _ := newInvitedVault(t)
	second := v.add(vaultContact{SubProfile: "sub-b", Role: roleInvitee, State: stateConnecting, Peer: "peer-b"})
	encoded, err := v.encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeVault(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.list()) != 2 || decoded.byPeer("peer-b") == nil || decoded.NextID != 3 {
		t.Fatalf("decoded vault = %+v", decoded.list())
	}
	removed := decoded.remove(second.ID)
	if removed == nil || decoded.byID(second.ID) != nil || decoded.bySubProfile("sub-a") == nil {
		t.Fatal("remove affected the wrong contact")
	}
	if next := decoded.add(vaultContact{SubProfile: "sub-c"}); next.ID != 3 {
		t.Fatalf("contact IDs are reused after removal: got %d", next.ID)
	}
	if _, err := decodeVault(`{"v":2,"next_id":1}`); err == nil {
		t.Fatal("unsupported vault version was accepted")
	}
}
