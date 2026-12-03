package cwtch

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"moire/privacy"
)

// The decoy is built when the duress password is configured; a duress
// unlock only switches to it, in well under 100 ms, whatever the size of the
// real data.
func TestDuressSwitchesToPrebuiltDecoyInstantly(t *testing.T) {
	ctx := context.Background()
	dir := newMarkedDataDir(t)
	alice := newMeshNode(t, dir, true)
	bob := newMeshNode(t, newMarkedDataDir(t), true)
	aliceID, _ := connect(t, alice, bob, "Bob")
	if err := alice.core.SendMessage(ctx, aliceID, "the real secret"); err != nil {
		t.Fatal(err)
	}
	alice.deliver(bob)
	// Some bulk so the real data is not trivially small.
	bulk := make([]byte, 4<<20)
	if err := os.WriteFile(filepath.Join(dir, "profiles", "bulk-real-data"), bulk, 0600); err != nil {
		t.Fatal(err)
	}
	realDirectories := profileDirectories(dir)
	realRoot := alice.rootID

	settings := privacy.DecoySettings{ProfileName: "Ana", Contacts: []string{"Mama", "Ion"}}
	if err := alice.core.SetDuressPassword(ctx, duressTestPassword, settings); err != nil {
		t.Fatal(err)
	}
	// The decoy exists on disk right away: a root and one sub-profile per
	// contact, encrypted with the duress password...
	var decoyDirectories []string
	for name := range profileDirectories(dir) {
		if !realDirectories[name] {
			decoyDirectories = append(decoyDirectories, name)
		}
	}
	if len(decoyDirectories) != 3 {
		t.Fatalf("pre-built decoy directories = %v, want 3", decoyDirectories)
	}
	for _, name := range decoyDirectories {
		if _, err := os.Stat(filepath.Join(dir, "profiles", name)); err != nil {
			t.Fatal(err)
		}
	}
	// ...but never loaded in the real session.
	if roots, err := alice.core.ListProfiles(ctx); err != nil || len(roots) != 1 || roots[0] != realRoot {
		t.Fatalf("real session lists %v, %v", roots, err)
	}
	alice.core.mu.Lock()
	loaded := len(alice.core.app.ListAllProfiles())
	alice.core.mu.Unlock()
	if loaded != 2 { // real root + Bob's sub-profile
		t.Fatalf("%d profiles loaded in the real session, want 2", loaded)
	}
	if contacts, err := alice.core.ListContacts(ctx); err != nil || len(contacts) != 1 {
		t.Fatalf("real contacts after pre-building = %+v %v", contacts, err)
	}
	// The guard still looks like any other guard: the decoy's directories
	// appear nowhere in the clear.
	guard, _ := os.ReadFile(filepath.Join(dir, "access.guard"))
	for _, name := range decoyDirectories {
		if strings.Contains(string(guard), name) {
			t.Fatal("decoy directory name stored in the clear")
		}
	}

	// Configuring it again replaces the previous decoy.
	if err := alice.core.SetDuressPassword(ctx, duressTestPassword, settings); err != nil {
		t.Fatal(err)
	}
	var replaced []string
	for name := range profileDirectories(dir) {
		if !realDirectories[name] {
			replaced = append(replaced, name)
		}
	}
	if len(replaced) != 3 {
		t.Fatalf("after reconfiguring: decoy directories = %v (old decoy not erased?)", replaced)
	}
	for _, name := range decoyDirectories {
		if slices.Contains(replaced, name) {
			t.Fatalf("old decoy directory %s survived reconfiguration", name)
		}
	}
	decoyDirectories = replaced

	// The unlock: the password check (PBKDF2, the same cost for every
	// unlock) followed by the switch.
	kdfStart := time.Now()
	decoy, matched, err := privacy.MatchDuressPassword(dir, duressTestPassword)
	kdf := time.Since(kdfStart)
	if err != nil || !matched || len(decoy.Directories) != 3 {
		t.Fatalf("guard match = %+v %v %v", decoy, matched, err)
	}
	alice.core.mu.Lock()
	switchStart := time.Now()
	roots, err := alice.core.switchToPrebuiltDecoyLocked(duressTestPassword, decoy)
	elapsed := time.Since(switchStart)
	alice.core.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// < 100 ms in a normal build; -race multiplies CPU-bound work (see
	// raceSlowdown), so the strict check runs without it.
	budget := 100 * time.Millisecond * raceSlowdown
	t.Logf("duress switch to the pre-built decoy: %v (budget %v; password check: %v)", elapsed, budget, kdf)
	if elapsed >= budget {
		t.Fatalf("duress switch took %v, want < %v", elapsed, budget)
	}
	if len(roots) != 1 || roots[0] == realRoot {
		t.Fatalf("roots after the switch = %v", roots)
	}

	// The real data is unreachable at once and destroyed right after.
	alice.core.waitForWipes()
	for name := range realDirectories {
		if _, err := os.Stat(filepath.Join(dir, "profiles", name)); !os.IsNotExist(err) {
			t.Fatalf("real profile directory %s survived duress: %v", name, err)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".wipe-") {
			t.Fatalf("quarantine %s was not erased", entry.Name())
		}
	}
	remaining := profileDirectories(dir)
	if len(remaining) != 3 {
		t.Fatalf("profile directories after duress = %v", remaining)
	}
	for _, name := range decoyDirectories {
		if !remaining[name] {
			t.Fatalf("pre-built decoy directory %s is missing", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "panic-password.json")); !os.IsNotExist(err) {
		t.Fatal("a verifier survived duress")
	}
	assertNoPlaintext(t, dir, "the real secret")

	// The pre-existing decoy opens like an ordinary, lived-in profile.
	info, err := alice.core.OpenProfile(ctx, roots[0])
	if err != nil || info.Name != "Ana" {
		t.Fatalf("decoy profile = %+v %v", info, err)
	}
	contacts, err := alice.core.ListContacts(ctx)
	if err != nil || len(contacts) != 2 || contacts[0].Label != "Mama" || contacts[1].Label != "Ion" {
		t.Fatalf("decoy contacts = %+v %v", contacts, err)
	}
	for _, contact := range contacts {
		if !contact.Ready || contact.SafetyNumber == "" {
			t.Fatalf("decoy contact not established: %+v", contact)
		}
		messages, err := alice.core.ListMessages(ctx, contact.ConversationID)
		if err != nil || len(messages) < 3 {
			t.Fatalf("decoy history = %+v %v", messages, err)
		}
		for _, message := range messages {
			sent, err := time.Parse(time.RFC3339Nano, message.Timestamp)
			if err != nil || !sent.Before(time.Now().Add(-time.Hour)) {
				t.Fatalf("decoy message time %q is not in the past", message.Timestamp)
			}
		}
	}
	// It does not fire again, and the decoy keeps Cwtch's default history
	// policy from now on, like any real profile.
	if _, triggered, err := alice.core.TriggerDuressIfMatches(ctx, duressTestPassword); err != nil || triggered {
		t.Fatalf("duress fired twice: %v %v", triggered, err)
	}
	alice.core.mu.Lock()
	for _, onion := range alice.core.app.ListAllProfiles() {
		conversations, _ := alice.core.app.GetPeer(onion).FetchConversations()
		for _, conversation := range conversations {
			if policy := conversation.Attributes[saveHistoryPath.ToString()]; policy != "" && policy != "DefaultDeleteHistory" {
				alice.core.mu.Unlock()
				t.Fatalf("decoy conversation keeps a non-default history policy %q", policy)
			}
		}
	}
	alice.core.mu.Unlock()
}

// The bridge-level unlock goes through the pre-built decoy and answers like
// a normal unlock.
func TestDuressUnlockUsesThePrebuiltDecoy(t *testing.T) {
	ctx := context.Background()
	dir := newMarkedDataDir(t)
	alice := newMeshNode(t, dir, true)
	if err := alice.core.SetDuressPassword(ctx, duressTestPassword, privacy.DecoySettings{}); err != nil {
		t.Fatal(err)
	}
	before := profileDirectories(dir)
	start := time.Now()
	roots, triggered, err := alice.core.TriggerDuressIfMatches(ctx, duressTestPassword)
	total := time.Since(start)
	if err != nil || !triggered || len(roots) != 1 {
		t.Fatalf("duress unlock = %v %v %v", roots, triggered, err)
	}
	t.Logf("full duress unlock including the password check: %v", total)
	alice.core.waitForWipes()
	after := profileDirectories(dir)
	if len(after) != 3 {
		t.Fatalf("directories after duress = %v", after)
	}
	for name := range after {
		if !before[name] {
			t.Fatalf("directory %s was created at unlock: the decoy was rebuilt, not switched to", name)
		}
	}
	if info, err := alice.core.OpenProfile(ctx, roots[0]); err != nil || info.Name != "Personal" {
		t.Fatalf("default decoy = %+v %v", info, err)
	}
}
