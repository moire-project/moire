package cwtch

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"moire/internal/moireproto"
)

func writeTempFile(t *testing.T, name string, size int) (string, []byte) {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path, data
}

// pumpFiles drives the sender's file pump synchronously (the background
// pump may run too; both are serialized by meshMu).
func (node *meshNode) pumpFiles() {
	node.core.meshMu.Lock()
	events := node.core.pumpFilesLocked(node.core.mesh)
	node.core.meshMu.Unlock()
	for _, notification := range events {
		if notification.Type == "protocol_error" {
			node.t.Fatalf("file pump error: %s", notification.Error)
		}
	}
}

func (node *meshNode) file(contactID int, id string) FileTransfer {
	node.t.Helper()
	files, err := node.core.ListFiles(context.Background(), contactID)
	if err != nil {
		node.t.Fatal(err)
	}
	for _, file := range files {
		if file.ID == id {
			return file
		}
	}
	node.t.Fatalf("file %s not listed in %+v", id, files)
	return FileTransfer{}
}

// relayFile pumps and delivers until the sender has sent everything, and
// returns every wire message that carried the file. drop, if set, decides
// which relayed messages are lost.
func relayFile(t *testing.T, from, to *meshNode, fromID int, id string, drop func(index int) bool) []wireMessage {
	t.Helper()
	var carried []wireMessage
	// The background pump may send too, at any moment: every message is
	// taken from the outbox here, counted, and then delivered or dropped.
	relay := func() {
		var kept []wireMessage
		for _, message := range from.takeOutbox() {
			index := len(carried)
			carried = append(carried, message)
			if drop == nil || !drop(index) {
				kept = append(kept, message)
			}
		}
		from.mu.Lock()
		from.outbox = append(kept, from.outbox...)
		from.mu.Unlock()
		from.deliver(to)
	}
	deadline := time.Now().Add(60 * time.Second)
	for from.file(fromID, id).Status != fileStatusSent {
		if time.Now().After(deadline) {
			t.Fatalf("file not sent: %+v", from.file(fromID, id))
		}
		from.pumpFiles()
		relay()
	}
	relay() // whatever the pump sent after the last poll
	return carried
}

func TestFileTransferEndToEndInSlicesOf6144(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")

	path, data := writeTempFile(t, "field-notes.zip", 25*moireproto.FileChunkDataSize+777)
	sent, err := alice.core.SendFile(ctx, aliceID, path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if sent.Name != "field-notes.zip" || sent.Size != len(data) || sent.SHA256 != hex.EncodeToString(digest[:]) ||
		sent.Chunks != moireproto.FileChunkCount(len(data)) || !sent.Outgoing {
		t.Fatalf("queued transfer = %+v", sent)
	}
	wire := relayFile(t, alice, bob, aliceID, sent.ID, nil)
	if len(wire) != sent.Chunks+1 {
		t.Fatalf("%d envelopes on the wire for %d slices + manifest", len(wire), sent.Chunks)
	}
	for index, message := range wire {
		body := unwrapFromCwtch(message.body)
		if len(body) != moireproto.MeshEnvelopeSize || !moireproto.LooksLikeMeshEnvelope([]byte(body)) {
			t.Fatalf("wire message %d is %d characters", index, len(body))
		}
		if len(message.body) != len(wire[0].body) {
			t.Fatal("file envelopes differ in size on the wire")
		}
		if strings.Contains(message.body, "field-notes") || strings.Contains(message.body, sent.SHA256[:12]) {
			t.Fatal("file metadata visible on the wire")
		}
	}
	received := bob.file(bobID, sent.ID)
	if received.Status != fileStatusReady || received.Outgoing || received.Done != received.Chunks || received.SHA256 != sent.SHA256 {
		t.Fatalf("received transfer = %+v", received)
	}
	// File packets never appear in either conversation history.
	for _, node := range []struct {
		n  *meshNode
		id int
	}{{alice, aliceID}, {bob, bobID}} {
		if history := node.n.messages(node.id); len(history) != 0 {
			t.Fatalf("file packets leaked into the history: %+v", history)
		}
	}
	if problems := bob.protocolErrors(); len(problems) != 0 {
		t.Fatalf("protocol errors: %v", problems)
	}

	// Keep a view of the RAM buffer to check that saving wipes it.
	bob.core.meshMu.Lock()
	buffer, err := bob.core.mesh.files.transfers[sent.ID].assembly.Data()
	bob.core.meshMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	destination := t.TempDir()
	savedPath, err := bob.core.SaveFile(ctx, sent.ID, destination)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(savedPath)
	if err != nil || !bytes.Equal(saved, data) {
		t.Fatalf("saved file differs: %v", err)
	}
	if filepath.Dir(savedPath) != destination || filepath.Base(savedPath) != "field-notes.zip" {
		t.Fatalf("saved at %s", savedPath)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(savedPath); info.Mode().Perm() != 0600 {
			t.Fatalf("saved file mode %v, want 0600", info.Mode().Perm())
		}
	}
	if !bytes.Equal(buffer, make([]byte, len(buffer))) {
		t.Fatal("the RAM copy was not wiped after saving")
	}
	if status := bob.file(bobID, sent.ID); status.Status != fileStatusSaved || status.SavedPath != savedPath {
		t.Fatalf("after save: %+v", status)
	}
	if _, err := bob.core.SaveFile(ctx, sent.ID, destination); err == nil {
		t.Fatal("a saved (wiped) file was saved twice")
	}
	// A second file with the same name never overwrites the first.
	again, _ := alice.core.SendFile(ctx, aliceID, path)
	relayFile(t, alice, bob, aliceID, again.ID, nil)
	second, err := bob.core.SaveFile(ctx, again.ID, destination)
	if err != nil || filepath.Base(second) != "field-notes (1).zip" {
		t.Fatalf("second save = %s, %v", second, err)
	}
	// Text messages still work after the transfers (ratchet in sync).
	if err := bob.core.SendMessage(ctx, bobID, "got it"); err != nil {
		t.Fatal(err)
	}
	bob.deliver(alice)
	history := alice.messages(aliceID)
	if len(history) != 1 || history[0].Body != "got it" {
		t.Fatalf("history after files: %+v", history)
	}
}

func TestFileTransferRejectsMissingSliceAndHashMismatch(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")

	// One slice lost in transit: the file never becomes ready, then fails.
	path, _ := writeTempFile(t, "map.gpx", 6*moireproto.FileChunkDataSize)
	lossy, err := alice.core.SendFile(ctx, aliceID, path)
	if err != nil {
		t.Fatal(err)
	}
	relayFile(t, alice, bob, aliceID, lossy.ID, func(index int) bool { return index == 3 })
	if got := bob.file(bobID, lossy.ID); got.Status != fileStatusReceiving || got.Done != lossy.Chunks-1 {
		t.Fatalf("lossy transfer = %+v", got)
	}
	if _, err := bob.core.SaveFile(ctx, lossy.ID, t.TempDir()); err == nil {
		t.Fatal("an incomplete file was saved")
	}
	bob.core.meshMu.Lock()
	bob.core.mesh.files.transfers[lossy.ID].updated = time.Now().Add(-2 * incomingFileIdle)
	bob.core.meshMu.Unlock()
	if got := bob.file(bobID, lossy.ID); got.Status != fileStatusFailed || got.Error == "" {
		t.Fatalf("stale transfer = %+v", got)
	}

	// The file changes after its manifest left: the SHA-256 check fails and
	// the RAM copy is wiped.
	path, _ = writeTempFile(t, "photo.png", 5*moireproto.FileChunkDataSize)
	altered, err := alice.core.SendFile(ctx, aliceID, path)
	if err != nil {
		t.Fatal(err)
	}
	alice.pumpFiles() // manifest and the first slices leave intact
	alice.core.meshMu.Lock()
	transfer := alice.core.mesh.files.transfers[altered.ID]
	transfer.data[len(transfer.data)-1] ^= 0xff
	alice.core.meshMu.Unlock()
	relayFile(t, alice, bob, aliceID, altered.ID, nil)
	got := bob.file(bobID, altered.ID)
	if got.Status != fileStatusFailed || !strings.Contains(got.Error, "SHA-256") {
		t.Fatalf("altered transfer = %+v", got)
	}
	bob.core.meshMu.Lock()
	if bob.core.mesh.files.transfers[altered.ID].assembly != nil {
		t.Error("a failed transfer kept its RAM buffer")
	}
	bob.core.meshMu.Unlock()
	if _, err := bob.core.SaveFile(ctx, altered.ID, t.TempDir()); err == nil {
		t.Fatal("a file that failed its SHA-256 check was saved")
	}

	// Disallowed or oversized files never leave.
	for name, size := range map[string]int{"run.exe": 10, "big.zip": moireproto.MaxFileSize + 1} {
		path, _ := writeTempFile(t, name, size)
		if _, err := alice.core.SendFile(ctx, aliceID, path); err == nil {
			t.Fatalf("%s was accepted for sending", name)
		}
	}
}

func TestFileSlicesTravelInCoverRoundsInPlaceOfChaff(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")
	alice.core.roundDispatchWindow = 20 * time.Millisecond
	alice.core.coverMu.Lock()
	alice.core.coverEnabled = true
	alice.core.coverMu.Unlock()

	path, data := writeTempFile(t, "notes.txt", 2*moireproto.FileChunkDataSize+1)
	sent, err := alice.core.SendFile(ctx, aliceID, path)
	if err != nil {
		t.Fatal(err)
	}
	alice.pumpFiles()
	if leaked := alice.takeOutbox(); len(leaked) != 0 {
		t.Fatal("the file pump bypassed the cover rounds")
	}
	var sizes []int
	for round := 0; round < sent.Chunks+1; round++ {
		start := time.Now().Add(-roundPrepareBudget)
		packets, _ := alice.core.prepareRound(ctx)
		alice.core.dispatchRound(ctx, start, packets)
		delivered := alice.deliver(bob)
		if len(delivered) != 1 {
			t.Fatalf("round %d sent %d envelopes, want exactly 1", round, len(delivered))
		}
		sizes = append(sizes, len(delivered[0].body))
	}
	// One more round: chaff again, same size.
	start := time.Now().Add(-roundPrepareBudget)
	packets, _ := alice.core.prepareRound(ctx)
	alice.core.dispatchRound(ctx, start, packets)
	delivered := alice.deliver(bob)
	if len(delivered) != 1 {
		t.Fatal("chaff round missing")
	}
	sizes = append(sizes, len(delivered[0].body))
	for _, size := range sizes {
		if size != sizes[0] {
			t.Fatalf("round envelope sizes differ: %v", sizes)
		}
	}
	if got := bob.file(bobID, sent.ID); got.Status != fileStatusReady {
		t.Fatalf("file over rounds = %+v", got)
	}
	savedPath, err := bob.core.SaveFile(ctx, sent.ID, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if saved, _ := os.ReadFile(savedPath); !bytes.Equal(saved, data) {
		t.Fatal("file over rounds differs")
	}
}

// Every file buffer is zeroed on Burn Identity and when the profile closes
// (Nuke closes it first).
func TestFileBuffersAreWipedOnBurnAndClose(t *testing.T) {
	ctx := context.Background()
	alice := newMeshNode(t, newDataDir(t), true)
	bob := newMeshNode(t, newDataDir(t), true)
	aliceID, bobID := connect(t, alice, bob, "Bob")
	carolA, carolB := connect(t, alice, bob, "Carol")

	ready := func(contactID int) []byte {
		path, _ := writeTempFile(t, "doc.pdf", 3*moireproto.FileChunkDataSize)
		sent, err := alice.core.SendFile(ctx, contactID, path)
		if err != nil {
			t.Fatal(err)
		}
		relayFile(t, alice, bob, contactID, sent.ID, nil)
		bob.core.meshMu.Lock()
		defer bob.core.meshMu.Unlock()
		buffer, err := bob.core.mesh.files.transfers[sent.ID].assembly.Data()
		if err != nil {
			t.Fatal(err)
		}
		return buffer
	}
	burned := ready(aliceID)
	closed := ready(carolA)
	// An outgoing file still queued on Bob's side.
	path, _ := writeTempFile(t, "out.txt", 4*moireproto.FileChunkDataSize)
	if _, err := bob.core.SendFile(ctx, carolB, path); err != nil {
		t.Fatal(err)
	}
	bob.core.meshMu.Lock()
	outgoing := bob.core.mesh.files.outgoing[carolB][0].data
	bob.core.meshMu.Unlock()

	if err := bob.core.BurnIdentity(ctx, bobID); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(burned, make([]byte, len(burned))) {
		t.Fatal("Burn Identity left the contact's file in RAM")
	}
	if files, _ := bob.core.ListFiles(ctx, bobID); len(files) != 0 {
		t.Fatalf("burned contact still lists files: %+v", files)
	}
	bob.core.mu.Lock()
	bob.core.closeMeshLocked()
	bob.core.mu.Unlock()
	if !bytes.Equal(closed, make([]byte, len(closed))) || !bytes.Equal(outgoing, make([]byte, len(outgoing))) {
		t.Fatal("closing the profile left file bytes in RAM")
	}
}
