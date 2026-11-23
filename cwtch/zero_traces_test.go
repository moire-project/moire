package cwtch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// Anti-forensics end to end: a chat leaves no plaintext fragment in either
// data directory nor in the temporary directory; Burn Identity and Nuke Mode
// release memory (debug.FreeOSMemory) after wiping, and Nuke leaves no
// profile data behind.
func TestChatBurnAndNukeLeaveNoPlaintextOnDiskOrInTmp(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	var released atomic.Int32
	previous := releaseMemory
	releaseMemory = func() { released.Add(1); previous() }
	defer func() { releaseMemory = previous }()

	ctx := context.Background()
	aliceDir, bobDir := newMarkedDataDir(t), newMarkedDataDir(t)
	alice := newMeshNode(t, aliceDir, true)
	bob := newMeshNode(t, bobDir, true)
	aliceID, bobID := connect(t, alice, bob, "Bob")

	random := make([]byte, 8)
	_, _ = rand.Read(random)
	secrets := []string{"zero-trace-" + hex.EncodeToString(random), "reply-" + hex.EncodeToString(random)}
	if err := alice.core.SendMessage(ctx, aliceID, secrets[0]); err != nil {
		t.Fatal(err)
	}
	alice.deliver(bob)
	if err := bob.core.SendMessage(ctx, bobID, secrets[1]); err != nil {
		t.Fatal(err)
	}
	bob.deliver(alice)
	if got := alice.messages(aliceID); len(got) != 2 || got[1].Body != secrets[1] {
		t.Fatalf("chat did not complete: %+v", got)
	}
	for _, secret := range secrets {
		for _, dir := range []string{aliceDir, bobDir, tmp} {
			assertNoPlaintext(t, dir, secret)
		}
	}
	// Nothing at all may be written to TMPDIR (it can outlive the session).
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Fatalf("files written to TMPDIR: %v", entries)
	}

	before := released.Load()
	if err := alice.core.BurnIdentity(ctx, aliceID); err != nil {
		t.Fatal(err)
	}
	if released.Load() == before {
		t.Fatal("Burn Identity did not release memory")
	}
	before = released.Load()
	if err := bob.core.NukeData(ctx); err != nil {
		t.Fatal(err)
	}
	if released.Load() < before+2 {
		t.Fatal("Nuke Mode did not release memory before and after erasing")
	}
	for _, secret := range secrets {
		assertNoPlaintext(t, aliceDir, secret)
		assertNoPlaintext(t, tmp, secret)
	}
	if left := profileDirectories(bobDir); len(left) != 0 {
		t.Fatalf("Nuke left profile data: %v", left)
	}
	_ = filepath.Walk(bobDir, func(path string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() && filepath.Ext(path) == ".db" {
			t.Fatalf("Nuke left a database: %s", path)
		}
		return nil
	})
}
