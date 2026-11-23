package cwtch

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cwtch.im/cwtch/event"
	"cwtch.im/cwtch/model/attr"
)

func subProfileOf(t *testing.T, node *meshNode, contactID int) *subProfile {
	t.Helper()
	node.core.meshMu.Lock()
	defer node.core.meshMu.Unlock()
	contact := node.core.mesh.vault.byID(contactID)
	sp := node.core.mesh.subs[contact.SubProfile]
	if sp == nil || sp.store.directory == "" {
		t.Fatal("sub-profile has no session directory")
	}
	return sp
}

func TestKeyMeshSessionIsAnEncryptedAtomicFile(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")
	sp := subProfileOf(t, bob, bobID)

	attributes := event.NewQueue()
	defer attributes.Shutdown()
	bob.core.app.GetEventBus(sp.onion).Subscribe(event.UpdatedProfileAttribute, attributes)
	for i := 0; i < 5; i++ {
		if err := bob.core.SendMessage(ctx, bobID, "persisted"); err != nil {
			t.Fatal(err)
		}
	}
	bob.deliver(alice)
	if n := len(alice.messages(aliceID)); n != 5 {
		t.Fatalf("alice received %d messages", n)
	}

	sealed, err := os.ReadFile(filepath.Join(sp.store.directory, sessionFileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, plaintext := range []string{`"rk"`, `"self"`, `"cks"`} {
		if bytes.Contains(sealed, []byte(plaintext)) {
			t.Fatalf("session file contains plaintext field %s", plaintext)
		}
	}
	entries, _ := os.ReadDir(sp.store.directory)
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("temporary file left behind: %s", entry.Name())
		}
	}
	if legacy, _ := sp.peer.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, sessionAttribute); legacy != "" {
		t.Fatal("the session is still written to the Cwtch profile attribute")
	}
	// Ratchet state (key material) is no longer broadcast on Cwtch's bus.
	time.Sleep(100 * time.Millisecond)
	for attributes.Len() > 0 {
		update := attributes.Next()
		if strings.Contains(update.Data[event.Key], sessionAttribute) {
			t.Fatal("Key Mesh state was published as a profile attribute event")
		}
	}
	// A tampered file is rejected, not silently used.
	sealed[len(sealed)-1] ^= 1
	tampered := sessionStore{profile: sp.peer, onion: sp.onion, directory: t.TempDir()}
	if err := os.WriteFile(tampered.path(), sealed, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := tampered.load(); err == nil {
		t.Fatal("a tampered session file was accepted")
	}
}

// A crash during a save leaves the previous session file intact (temporary
// file + fsync + rename); a stray temporary file is ignored. A truncated
// session file is rejected with an error at every length, never loaded as a
// fresh or partial ratchet, and never panics.
func TestKeyMeshSessionSurvivesCrashesAndRejectsTruncation(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")
	sp := subProfileOf(t, bob, bobID)
	if err := bob.core.SendMessage(ctx, bobID, "before the crash"); err != nil {
		t.Fatal(err)
	}
	bob.deliver(alice)
	store := sp.store
	good, err := os.ReadFile(store.path())
	if err != nil {
		t.Fatal(err)
	}
	// Partial temporary files from interrupted saves.
	for i, cut := range []int{0, len(good) / 3, len(good) - 1} {
		name := filepath.Join(store.directory, "."+sessionFileName+".tmp-crash"+strconv.Itoa(i))
		if err := os.WriteFile(name, good[:cut], 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.load(); err != nil {
		t.Fatalf("session unusable after interrupted saves: %v", err)
	}
	for cut := 0; cut < len(good); cut += max(1, len(good)/97) {
		copyStore := sessionStore{profile: store.profile, onion: store.onion, directory: t.TempDir()}
		if err := os.WriteFile(copyStore.path(), good[:cut], 0600); err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("truncated to %d bytes: panic %v", cut, r)
				}
			}()
			if session, err := copyStore.load(); err == nil || session != nil {
				t.Fatalf("session truncated to %d of %d bytes was accepted", cut, len(good))
			}
		}()
	}
	// The conversation continues on the intact state.
	if err := bob.core.SendMessage(ctx, bobID, "after the crash"); err != nil {
		t.Fatal(err)
	}
	bob.deliver(alice)
	if got := alice.messages(aliceID); len(got) != 2 || got[1].Body != "after the crash" {
		t.Fatalf("alice messages = %+v", got)
	}
}

func TestLegacyAttributeSessionIsMigrated(t *testing.T) {
	ctx := context.Background()
	aliceDir := newDataDir(t)
	alice := newMeshNode(t, aliceDir, true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")
	sp := subProfileOf(t, alice, aliceID)

	// Recreate the pre-3.0.1 layout: state only in the profile attribute.
	alice.core.meshMu.Lock()
	raw, err := alice.core.mesh.sessions[aliceID].Marshal()
	alice.core.meshMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	sp.peer.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, sessionAttribute, base64.StdEncoding.EncodeToString(raw))
	if err := os.Remove(filepath.Join(sp.store.directory, sessionFileName)); err != nil {
		t.Fatal(err)
	}
	alice.stop()

	reopened := newMeshNode(t, aliceDir, false)
	if err := bob.core.SendMessage(ctx, bobID, "after migration"); err != nil {
		t.Fatal(err)
	}
	bob.deliver(reopened)
	if messages := reopened.messages(aliceID); len(messages) != 1 || messages[0].Body != "after migration" {
		t.Fatalf("history after migration = %+v", messages)
	}
	migrated := subProfileOf(t, reopened, aliceID)
	if _, err := os.Stat(filepath.Join(migrated.store.directory, sessionFileName)); err != nil {
		t.Fatalf("session was not migrated to its file: %v", err)
	}
	if legacy, _ := migrated.peer.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, sessionAttribute); legacy != "" {
		t.Fatal("legacy session attribute was not cleared")
	}
}

func TestSessionWriteFailureReportsTheCauseAndSendsNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	_, bobID := connect(t, alice, bob, "Bob")
	sp := subProfileOf(t, bob, bobID)
	if err := os.Chmod(sp.store.directory, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sp.store.directory, 0700) })

	err := bob.core.SendMessage(ctx, bobID, "must not leave")
	if err == nil || !strings.Contains(err.Error(), "persist Key Mesh session") ||
		!strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("send error = %v, want the underlying cause", err)
	}
	if pending := bob.takeOutbox(); len(pending) != 0 {
		t.Fatal("an envelope was sent although its ratchet state could not be saved")
	}
	if err := os.Chmod(sp.store.directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := bob.core.SendMessage(ctx, bobID, "recovered"); err != nil {
		t.Fatalf("send after the directory became writable: %v", err)
	}
}
