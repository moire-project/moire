package cwtch

// Encrypted file transfer (internal/moireproto/file.go).
//
// Sending: SendFile reads the file into RAM (at most moireproto.MaxFileSize)
// and queues it for the contact. The file pump then sends the encrypted
// manifest and every slice as ordinary Key Mesh envelopes (6144 characters,
// header encrypted), a few per tick while the contact is reachable. With
// paranoid cover rounds enabled the pump stays idle: each round carries the
// next file packet in place of chaff, so the constant one-envelope-per-round
// rhythm is kept (and a file then takes many rounds).
//
// Receiving: slices are reassembled in RAM only. A complete file is checked
// against the SHA-256 of its manifest before it can be saved; a failed check
// wipes it. Nothing touches the disk until SaveFile, and every buffer is
// zeroed on Burn Identity, on close and on Nuke.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"moire/internal/moireproto"
)

const (
	// filePumpInterval and fileSlicesPerTick pace a transfer outside cover
	// rounds (about 40 envelopes, ~90 KB of file data, per second).
	filePumpInterval  = 100 * time.Millisecond
	fileSlicesPerTick = 4
	// Bounds on what a contact can make us hold in RAM.
	maxOutgoingFilesPerContact = 4
	maxIncomingFilesPerContact = 2
	maxIncomingFileBytes       = 3 * moireproto.MaxFileSize
	// incomingFileIdle is how long an incomplete incoming file may wait for
	// its next slice before it is wiped as failed.
	incomingFileIdle = 15 * time.Minute
	// fileProgressEvery bounds progress events to one per this many slices.
	fileProgressEvery = 32
)

const (
	fileStatusQueued    = "queued"
	fileStatusSending   = "sending"
	fileStatusSent      = "sent"
	fileStatusReceiving = "receiving"
	fileStatusReady     = "ready"
	fileStatusSaved     = "saved"
	fileStatusFailed    = "failed"
)

var errUnknownFile = errors.New("unknown file transfer")

// FileTransfer is one file transfer as shown to the UI.
type FileTransfer struct {
	ID             string `json:"id"`
	ConversationID int    `json:"conversation_id"`
	Name           string `json:"name"`
	Size           int    `json:"size"`
	Chunks         int    `json:"chunks"`
	Done           int    `json:"done"`
	Outgoing       bool   `json:"outgoing"`
	Status         string `json:"status"`
	SHA256         string `json:"sha256"`
	Error          string `json:"error,omitempty"`
	SavedPath      string `json:"saved_path,omitempty"`
}

type fileTransfer struct {
	manifest  moireproto.FileManifest
	contactID int
	outgoing  bool
	created   time.Time
	updated   time.Time
	status    string
	err       string
	savedPath string

	// outgoing: the file in RAM and the next packet (0: manifest, i+1: slice i)
	data []byte
	next int
	// incoming
	assembly *moireproto.FileAssembly
}

func (transfer *fileTransfer) done() int {
	if transfer.outgoing {
		return max(transfer.next-1, 0)
	}
	if transfer.assembly == nil {
		if transfer.status == fileStatusSaved {
			return transfer.manifest.Chunks
		}
		return 0
	}
	return transfer.assembly.Received()
}

func (transfer *fileTransfer) wipe() {
	clear(transfer.data)
	transfer.data = nil
	transfer.assembly.Wipe()
	transfer.assembly = nil
}

func (transfer *fileTransfer) fail(reason string) {
	transfer.wipe()
	transfer.status = fileStatusFailed
	transfer.err = reason
	transfer.updated = time.Now()
}

func (transfer *fileTransfer) public() FileTransfer {
	return FileTransfer{
		ID:             transfer.manifest.ID,
		ConversationID: transfer.contactID,
		Name:           transfer.manifest.Name,
		Size:           transfer.manifest.Size,
		Chunks:         transfer.manifest.Chunks,
		Done:           transfer.done(),
		Outgoing:       transfer.outgoing,
		Status:         transfer.status,
		SHA256:         transfer.manifest.SHA256,
		Error:          transfer.err,
		SavedPath:      transfer.savedPath,
	}
}

// fileState is the RAM-only file transfer state of the open root profile.
// Guarded by core.meshMu.
type fileState struct {
	transfers map[string]*fileTransfer
	outgoing  map[int][]*fileTransfer // per contact, in sending order
	pumping   bool
}

func (files *fileState) init() {
	if files.transfers == nil {
		files.transfers = make(map[string]*fileTransfer)
		files.outgoing = make(map[int][]*fileTransfer)
	}
}

// wipe zeroes every file buffer (close, Nuke).
func (files *fileState) wipe() {
	for _, transfer := range files.transfers {
		transfer.wipe()
	}
	files.transfers = nil
	files.outgoing = nil
}

// dropContact wipes every transfer of one contact (Burn Identity).
func (files *fileState) dropContact(contactID int) {
	for id, transfer := range files.transfers {
		if transfer.contactID == contactID {
			transfer.wipe()
			delete(files.transfers, id)
		}
	}
	delete(files.outgoing, contactID)
}

func (files *fileState) popOutgoing(contactID int, transfer *fileTransfer) {
	queue := files.outgoing[contactID]
	for index, queued := range queue {
		if queued == transfer {
			queue = append(queue[:index:index], queue[index+1:]...)
			break
		}
	}
	if len(queue) == 0 {
		delete(files.outgoing, contactID)
	} else {
		files.outgoing[contactID] = queue
	}
}

// expireStale fails incoming transfers that stopped receiving slices.
func (files *fileState) expireStale(now time.Time) {
	for _, transfer := range files.transfers {
		if !transfer.outgoing && transfer.status == fileStatusReceiving && now.Sub(transfer.updated) > incomingFileIdle {
			transfer.fail("the transfer stopped: slices are missing")
		}
	}
}

// readFileForSending reads path into RAM, refusing anything too large or of
// a type that is not allowed before reading its content.
func readFileForSending(path string) (string, []byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", nil, fmt.Errorf("file path is required")
	}
	name := filepath.Base(path)
	if !moireproto.FileTypeAllowed(name) {
		return "", nil, moireproto.ErrFileTypeNotAllowed
	}
	handle, err := os.Open(path)
	if err != nil {
		return "", nil, fmt.Errorf("open file: %w", err)
	}
	defer handle.Close()
	info, err := handle.Stat()
	if err != nil {
		return "", nil, fmt.Errorf("read file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("only regular files can be sent")
	}
	if info.Size() > moireproto.MaxFileSize {
		return "", nil, moireproto.ErrFileTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(handle, moireproto.MaxFileSize+1))
	if err != nil {
		clear(data)
		return "", nil, fmt.Errorf("read file: %w", err)
	}
	if len(data) > moireproto.MaxFileSize {
		clear(data)
		return "", nil, moireproto.ErrFileTooLarge
	}
	return name, data, nil
}

// SendFile queues the file at path for contactID.
func (core *officialCore) SendFile(ctx context.Context, contactID int, path string) (FileTransfer, error) {
	name, data, err := readFileForSending(path)
	if err != nil {
		return FileTransfer{}, err
	}
	return core.sendFileData(ctx, contactID, name, data)
}

// sendFileData queues data (owned by the transfer from now on).
func (core *officialCore) sendFileData(ctx context.Context, contactID int, name string, data []byte) (FileTransfer, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	m, err := core.activeMeshLocked(ctx)
	if err != nil {
		clear(data)
		return FileTransfer{}, err
	}
	manifest, err := moireproto.NewFileManifest(name, data)
	if err != nil {
		clear(data)
		return FileTransfer{}, err
	}
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	contact := m.vault.byID(contactID)
	if contact == nil {
		clear(data)
		return FileTransfer{}, errUnknownContact
	}
	sp := m.subs[contact.SubProfile]
	if contact.State != stateActive || sp == nil {
		clear(data)
		return FileTransfer{}, fmt.Errorf("this contact has not completed the invitation handshake yet")
	}
	if session, err := core.sessionLocked(m, sp, contact.ID); err != nil || !session.CanSend() {
		clear(data)
		return FileTransfer{}, fmt.Errorf("the secure session with this contact is still being established; try again once the contact is online")
	}
	m.files.init()
	if len(m.files.outgoing[contactID]) >= maxOutgoingFilesPerContact {
		clear(data)
		return FileTransfer{}, fmt.Errorf("too many files are waiting for this contact")
	}
	now := time.Now()
	transfer := &fileTransfer{
		manifest: manifest, contactID: contactID, outgoing: true,
		created: now, updated: now, status: fileStatusQueued, data: data,
	}
	m.files.transfers[manifest.ID] = transfer
	m.files.outgoing[contactID] = append(m.files.outgoing[contactID], transfer)
	core.startFilePumpLocked(m)
	core.notify(Event{Type: "file", ConversationID: contactID})
	return transfer.public(), nil
}

// ListFiles lists the file transfers of contactID (0: every contact).
func (core *officialCore) ListFiles(ctx context.Context, contactID int) ([]FileTransfer, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	m, err := core.activeMeshLocked(ctx)
	if err != nil {
		return nil, err
	}
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	m.files.expireStale(time.Now())
	type entry struct {
		created time.Time
		public  FileTransfer
	}
	var entries []entry
	for _, transfer := range m.files.transfers {
		if contactID == 0 || transfer.contactID == contactID {
			entries = append(entries, entry{transfer.created, transfer.public()})
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].created.Before(entries[j].created) })
	files := make([]FileTransfer, 0, len(entries))
	for _, item := range entries {
		files = append(files, item.public)
	}
	return files, nil
}

// SaveFile writes a received, SHA-256-verified file into directory and
// wipes it from RAM. An existing file is never overwritten.
func (core *officialCore) SaveFile(ctx context.Context, transferID, directory string) (string, error) {
	core.mu.Lock()
	defer core.mu.Unlock()

	m, err := core.activeMeshLocked(ctx)
	if err != nil {
		return "", err
	}
	directory = strings.TrimSpace(directory)
	if directory == "" {
		return "", fmt.Errorf("destination folder is required")
	}
	if info, err := os.Stat(directory); err != nil || !info.IsDir() {
		return "", fmt.Errorf("destination folder does not exist")
	}
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	transfer := m.files.transfers[transferID]
	if transfer == nil || transfer.outgoing {
		return "", errUnknownFile
	}
	if transfer.status != fileStatusReady || transfer.assembly == nil {
		return "", fmt.Errorf("this file is not ready to be saved (%s)", transfer.status)
	}
	data, err := transfer.assembly.Data() // checks SHA-256 again
	if err != nil {
		transfer.fail(err.Error())
		return "", err
	}
	path, err := writeNewFile(directory, transfer.manifest.Name, data)
	if err != nil {
		return "", err
	}
	transfer.wipe()
	transfer.status = fileStatusSaved
	transfer.savedPath = path
	transfer.updated = time.Now()
	core.notify(Event{Type: "file", ConversationID: transfer.contactID})
	return path, nil
}

// DiscardFile wipes a transfer from RAM; an outgoing one stops sending.
func (core *officialCore) DiscardFile(ctx context.Context, transferID string) error {
	core.mu.Lock()
	defer core.mu.Unlock()

	m, err := core.activeMeshLocked(ctx)
	if err != nil {
		return err
	}
	core.meshMu.Lock()
	defer core.meshMu.Unlock()
	transfer := m.files.transfers[transferID]
	if transfer == nil {
		return errUnknownFile
	}
	transfer.wipe()
	if transfer.outgoing {
		m.files.popOutgoing(transfer.contactID, transfer)
	}
	delete(m.files.transfers, transferID)
	core.notify(Event{Type: "file", ConversationID: transfer.contactID})
	return nil
}

// writeNewFile creates name (or "name (n).ext") in directory, owner-only,
// and fsyncs it. It never overwrites or follows an existing file.
func writeNewFile(directory, name string, data []byte) (string, error) {
	extension := filepath.Ext(name)
	stem := strings.TrimSuffix(name, extension)
	for attempt := 0; attempt < 1000; attempt++ {
		candidate := name
		if attempt > 0 {
			candidate = stem + " (" + strconv.Itoa(attempt) + ")" + extension
		}
		path := filepath.Join(directory, candidate)
		handle, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("save file: %w", err)
		}
		_, err = handle.Write(data)
		if err == nil {
			err = handle.Sync()
		}
		if closeErr := handle.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(path)
			return "", fmt.Errorf("save file: %w", err)
		}
		return path, nil
	}
	return "", fmt.Errorf("save file: too many files named %q", name)
}

// ---------------------------------------------------------------------------
// Sending

// nextFilePacketLocked returns the next packet of contactID's oldest queued
// file and its step (to advance only that step once it was sent).
func nextFilePacketLocked(m *meshState, contactID int) (*fileTransfer, int, moireproto.PacketType, []byte, error) {
	queue := m.files.outgoing[contactID]
	if len(queue) == 0 {
		return nil, 0, "", nil, nil
	}
	transfer := queue[0]
	step := transfer.next
	if step == 0 {
		payload, err := transfer.manifest.Encode()
		return transfer, step, moireproto.FileManifestPacket, payload, err
	}
	payload, err := moireproto.EncodeFileChunk(transfer.manifest, transfer.data, step-1)
	return transfer, step, moireproto.FileChunkPacket, payload, err
}

// advanceFileLocked records that step of transfer was sent.
func (core *officialCore) advanceFileLocked(m *meshState, transfer *fileTransfer, step int) []Event {
	if transfer.next != step || transfer.status == fileStatusFailed || transfer.data == nil {
		return nil // already advanced, cancelled or wiped meanwhile
	}
	transfer.next++
	transfer.status = fileStatusSending
	transfer.updated = time.Now()
	if transfer.next > transfer.manifest.Chunks {
		clear(transfer.data)
		transfer.data = nil
		transfer.status = fileStatusSent
		m.files.popOutgoing(transfer.contactID, transfer)
		return []Event{{Type: "file", ConversationID: transfer.contactID}}
	}
	if step%fileProgressEvery == 0 {
		return []Event{{Type: "file", ConversationID: transfer.contactID}}
	}
	return nil
}

// sealFilePacketLocked encrypts one file packet and persists the ratchet
// before the envelope leaves (as for every other envelope).
func (core *officialCore) sealFilePacketLocked(sp *subProfile, session *moireproto.Session, packetType moireproto.PacketType, payload []byte) ([]byte, error) {
	envelope, err := session.Seal(packetType, payload)
	if err != nil {
		return nil, fmt.Errorf("encrypt file slice: %w", err)
	}
	if err := sp.store.save(session); err != nil {
		clear(envelope)
		return nil, err
	}
	return envelope, nil
}

func (core *officialCore) startFilePumpLocked(m *meshState) {
	if m.files.pumping {
		return
	}
	m.files.pumping = true
	go core.runFilePump(m)
}

// runFilePump sends queued file packets outside cover rounds until every
// queue is empty or the profile is closed.
func (core *officialCore) runFilePump(m *meshState) {
	ticker := time.NewTicker(filePumpInterval)
	defer ticker.Stop()
	for range ticker.C {
		core.meshMu.Lock()
		if core.mesh != m {
			m.files.pumping = false
			core.meshMu.Unlock()
			return
		}
		events := core.pumpFilesLocked(m)
		more := len(m.files.outgoing) > 0
		if !more {
			m.files.pumping = false
		}
		core.meshMu.Unlock()
		for _, notification := range events {
			core.notify(notification)
		}
		if !more {
			return
		}
	}
}

// pumpFilesLocked sends up to fileSlicesPerTick packets per reachable
// contact. With cover rounds the rounds carry file packets instead.
func (core *officialCore) pumpFilesLocked(m *meshState) []Event {
	if core.torOffline.Load() || core.roundsEnabled() {
		return nil
	}
	var events []Event
	for contactID := range m.files.outgoing {
		contact := m.vault.byID(contactID)
		if contact == nil {
			m.files.dropContact(contactID)
			continue
		}
		sp := m.subs[contact.SubProfile]
		if sp == nil || contact.State != stateActive || contact.ConversationID <= 0 || !core.reachable(sp, contact) {
			continue
		}
		session, err := core.sessionLocked(m, sp, contact.ID)
		if err != nil || !session.CanSend() {
			continue
		}
		for sent := 0; sent < fileSlicesPerTick; sent++ {
			transfer, step, packetType, payload, err := nextFilePacketLocked(m, contactID)
			if transfer == nil {
				break
			}
			if err != nil {
				clear(payload)
				transfer.fail(err.Error())
				m.files.popOutgoing(contactID, transfer)
				events = append(events, Event{Type: "file", ConversationID: contactID})
				continue
			}
			envelope, err := core.sealFilePacketLocked(sp, session, packetType, payload)
			clear(payload)
			if err == nil {
				err = core.sendTransientLocked(sp, contact.ConversationID, string(envelope))
				clear(envelope)
			}
			if err != nil {
				// Sealed again, with fresh keys, on the next tick.
				events = append(events, protocolError(contact.Peer, fmt.Errorf("file slice not sent yet: %w", err)))
				break
			}
			events = append(events, core.advanceFileLocked(m, transfer, step)...)
		}
	}
	return events
}

// ---------------------------------------------------------------------------
// Receiving

// receiveFilePacketLocked handles one decrypted file packet from contact.
func (core *officialCore) receiveFilePacketLocked(m *meshState, contact *vaultContact, packetType moireproto.PacketType, payload []byte) []Event {
	m.files.init()
	now := time.Now()
	m.files.expireStale(now)
	changed := Event{Type: "file", ConversationID: contact.ID}
	switch packetType {
	case moireproto.FileManifestPacket:
		manifest, err := moireproto.DecodeFileManifest(payload)
		if err != nil {
			return []Event{protocolError(contact.Peer, fmt.Errorf("rejected a file: %w", err))}
		}
		if m.files.transfers[manifest.ID] != nil {
			return nil // re-delivered manifest
		}
		active, held := 0, 0
		for _, transfer := range m.files.transfers {
			if transfer.outgoing || transfer.assembly == nil {
				continue
			}
			held += transfer.manifest.Size
			if transfer.contactID == contact.ID && transfer.status == fileStatusReceiving {
				active++
			}
		}
		if active >= maxIncomingFilesPerContact || held+manifest.Size > maxIncomingFileBytes {
			return []Event{protocolError(contact.Peer, fmt.Errorf("rejected a file: too many files are being received; save or discard some first"))}
		}
		assembly, err := moireproto.NewFileAssembly(manifest)
		if err != nil {
			return []Event{protocolError(contact.Peer, fmt.Errorf("rejected a file: %w", err))}
		}
		m.files.transfers[manifest.ID] = &fileTransfer{
			manifest: manifest, contactID: contact.ID, created: now, updated: now,
			status: fileStatusReceiving, assembly: assembly,
		}
		return []Event{changed}
	case moireproto.FileChunkPacket:
		chunk, err := moireproto.DecodeFileChunk(payload)
		if err != nil {
			return []Event{protocolError(contact.Peer, err)}
		}
		transfer := m.files.transfers[chunk.ID]
		if transfer == nil || transfer.outgoing || transfer.contactID != contact.ID {
			return nil // slice of an unknown, discarded or foreign transfer
		}
		if transfer.status != fileStatusReceiving || transfer.assembly == nil {
			return nil // late duplicate after completion or failure
		}
		if err := transfer.assembly.Add(chunk); err != nil {
			transfer.fail(err.Error())
			return []Event{changed, protocolError(contact.Peer, fmt.Errorf("file transfer failed: %w", err))}
		}
		transfer.updated = now
		if !transfer.assembly.Complete() {
			if transfer.assembly.Received()%fileProgressEvery == 0 {
				return []Event{changed}
			}
			return nil
		}
		if err := transfer.assembly.Verify(); err != nil {
			transfer.fail(err.Error())
			return []Event{changed, protocolError(contact.Peer, fmt.Errorf("file transfer failed: %w", err))}
		}
		transfer.status = fileStatusReady
		return []Event{changed}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Engine

type fileCore interface {
	SendFile(context.Context, int, string) (FileTransfer, error)
	ListFiles(context.Context, int) ([]FileTransfer, error)
	SaveFile(context.Context, string, string) (string, error)
	DiscardFile(context.Context, string) error
}

func (engine *Engine) fileCore(ctx context.Context) (fileCore, error) {
	if err := engine.ensureStarted(ctx); err != nil {
		return nil, err
	}
	core, ok := engine.core.(fileCore)
	if !ok {
		return nil, fmt.Errorf("Cwtch core does not support file transfer")
	}
	return core, nil
}

func (engine *Engine) SendFile(ctx context.Context, contactID int, path string) (FileTransfer, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()
	core, err := engine.fileCore(ctx)
	if err != nil {
		return FileTransfer{}, err
	}
	transfer, err := core.SendFile(ctx, contactID, path)
	if err != nil {
		return FileTransfer{}, fmt.Errorf("send file: %w", err)
	}
	return transfer, nil
}

func (engine *Engine) ListFiles(ctx context.Context, contactID int) ([]FileTransfer, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()
	core, err := engine.fileCore(ctx)
	if err != nil {
		return nil, err
	}
	return core.ListFiles(ctx, contactID)
}

func (engine *Engine) SaveFile(ctx context.Context, transferID, directory string) (string, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()
	core, err := engine.fileCore(ctx)
	if err != nil {
		return "", err
	}
	return core.SaveFile(ctx, transferID, directory)
}

func (engine *Engine) DiscardFile(ctx context.Context, transferID string) error {
	engine.mu.Lock()
	defer engine.mu.Unlock()
	core, err := engine.fileCore(ctx)
	if err != nil {
		return err
	}
	return core.DiscardFile(ctx, transferID)
}
