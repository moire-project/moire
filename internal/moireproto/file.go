package moireproto

// Encrypted file transfer over the Key Mesh.
//
// A file is sent as one manifest packet followed by its slices. Each of them
// is an ordinary Key Mesh envelope (exactly MeshEnvelopeSize characters,
// header encrypted): the packet type is inside the ciphertext, so on the
// wire a file transfer cannot be told apart from messages or chaff, and no
// file metadata ever leaves unencrypted.
//
//   - Manifest (FileManifestPacket): transfer ID, file name, total size,
//     number of slices and the SHA-256 of the whole file.
//   - Slice (FileChunkPacket): transfer ID || slice index || data. Every
//     slice but the last carries exactly FileChunkDataSize bytes.
//
// The receiver reassembles slices in RAM only (FileAssembly), checks the
// SHA-256 of the complete file before it can be saved, and wipes the buffer
// on failure, on close and on Nuke.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	FileManifestPacket PacketType = "file-manifest"
	FileChunkPacket    PacketType = "file-chunk"

	// MaxFileSize is the largest file MOIRÉ sends: a safe size over Tor v3.
	MaxFileSize = 10 << 20

	// FileTransferIDSize is the size of the random transfer ID.
	FileTransferIDSize = 16
	fileChunkHeader    = FileTransferIDSize + 4
	// FileChunkDataSize is the file data carried by one slice envelope.
	FileChunkDataSize = MaxMeshPayloadSize - fileChunkHeader

	maxFileNameLength   = 128
	fileManifestVersion = 1
)

// AllowedFileExtensions lists the file types MOIRÉ sends and accepts.
var AllowedFileExtensions = []string{".zip", ".pdf", ".png", ".jpg", ".jpeg", ".gpx", ".txt", ".mcase"}

var (
	ErrFileTooLarge       = fmt.Errorf("file is larger than %d MB", MaxFileSize>>20)
	ErrFileTypeNotAllowed = errors.New("file type is not allowed (zip, pdf, png, jpg, gpx, txt, mcase)")
	ErrFileIncomplete     = errors.New("file transfer is incomplete: a slice is missing")
	ErrFileHashMismatch   = errors.New("file transfer failed its SHA-256 check")
	ErrInvalidFilePacket  = errors.New("invalid MOIRÉ file packet")
)

// FileManifest describes one file transfer.
type FileManifest struct {
	Version int    `json:"v"`
	ID      string `json:"id"` // hex of FileTransferIDSize random bytes
	Name    string `json:"name"`
	Size    int    `json:"size"`
	Chunks  int    `json:"chunks"`
	SHA256  string `json:"sha256"` // hex
}

// SanitizeFileName reduces name to a safe base name with an allowed
// extension. It rejects path tricks, control characters and hidden files.
func SanitizeFileName(name string) (string, error) {
	name = strings.TrimSpace(name)
	// Base name for both separators, whatever the platform.
	if index := strings.LastIndexAny(name, `/\`); index >= 0 {
		name = name[index+1:]
	}
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || strings.HasPrefix(name, ".") || !utf8.ValidString(name) {
		return "", fmt.Errorf("%w: invalid file name", ErrInvalidFilePacket)
	}
	for _, r := range name {
		if unicode.IsControl(r) || strings.ContainsRune(`<>:"|?*`, r) {
			return "", fmt.Errorf("%w: invalid character in file name", ErrInvalidFilePacket)
		}
	}
	if len(name) > maxFileNameLength {
		extension := filepath.Ext(name)
		stem := name[:maxFileNameLength-len(extension)]
		for !utf8.ValidString(stem) {
			stem = stem[:len(stem)-1]
		}
		name = stem + extension
	}
	if !FileTypeAllowed(name) {
		return "", ErrFileTypeNotAllowed
	}
	return name, nil
}

// FileTypeAllowed reports whether name has an allowed extension.
func FileTypeAllowed(name string) bool {
	extension := strings.ToLower(filepath.Ext(name))
	for _, allowed := range AllowedFileExtensions {
		if extension == allowed {
			return true
		}
	}
	return false
}

// FileChunkCount is the number of slices a file of size bytes needs.
func FileChunkCount(size int) int {
	if size <= 0 {
		return 1 // an empty file still sends one (empty) slice
	}
	return (size + FileChunkDataSize - 1) / FileChunkDataSize
}

// NewFileManifest checks data and describes it for sending.
func NewFileManifest(name string, data []byte) (FileManifest, error) {
	safeName, err := SanitizeFileName(name)
	if err != nil {
		return FileManifest{}, err
	}
	if len(data) > MaxFileSize {
		return FileManifest{}, ErrFileTooLarge
	}
	id := make([]byte, FileTransferIDSize)
	if _, err := rand.Read(id); err != nil {
		return FileManifest{}, fmt.Errorf("generate file transfer ID: %w", err)
	}
	digest := sha256.Sum256(data)
	return FileManifest{
		Version: fileManifestVersion,
		ID:      hex.EncodeToString(id),
		Name:    safeName,
		Size:    len(data),
		Chunks:  FileChunkCount(len(data)),
		SHA256:  hex.EncodeToString(digest[:]),
	}, nil
}

// Encode serializes the manifest as a packet payload.
func (manifest FileManifest) Encode() ([]byte, error) {
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return nil, err
	}
	if len(encoded) > MaxMeshPayloadSize {
		return nil, ErrMessageTooLarge
	}
	return encoded, nil
}

// DecodeFileManifest parses and validates a received manifest.
func DecodeFileManifest(payload []byte) (FileManifest, error) {
	var manifest FileManifest
	if err := json.Unmarshal(payload, &manifest); err != nil {
		return FileManifest{}, fmt.Errorf("%w: manifest", ErrInvalidFilePacket)
	}
	if err := manifest.validate(); err != nil {
		return FileManifest{}, err
	}
	return manifest, nil
}

func (manifest FileManifest) validate() error {
	if manifest.Version != fileManifestVersion {
		return fmt.Errorf("%w: unsupported manifest version", ErrInvalidFilePacket)
	}
	if id, err := hex.DecodeString(manifest.ID); err != nil || len(id) != FileTransferIDSize {
		return fmt.Errorf("%w: transfer ID", ErrInvalidFilePacket)
	}
	if digest, err := hex.DecodeString(manifest.SHA256); err != nil || len(digest) != sha256.Size {
		return fmt.Errorf("%w: SHA-256", ErrInvalidFilePacket)
	}
	if manifest.Size < 0 || manifest.Size > MaxFileSize {
		return ErrFileTooLarge
	}
	if manifest.Chunks != FileChunkCount(manifest.Size) {
		return fmt.Errorf("%w: slice count", ErrInvalidFilePacket)
	}
	safeName, err := SanitizeFileName(manifest.Name)
	if err != nil {
		return err
	}
	if safeName != manifest.Name {
		return fmt.Errorf("%w: file name", ErrInvalidFilePacket)
	}
	return nil
}

// EncodeFileChunk builds the payload of slice index of data.
func EncodeFileChunk(manifest FileManifest, data []byte, index int) ([]byte, error) {
	if index < 0 || index >= manifest.Chunks {
		return nil, fmt.Errorf("%w: slice index", ErrInvalidFilePacket)
	}
	id, err := hex.DecodeString(manifest.ID)
	if err != nil || len(id) != FileTransferIDSize {
		return nil, fmt.Errorf("%w: transfer ID", ErrInvalidFilePacket)
	}
	start := index * FileChunkDataSize
	end := min(start+FileChunkDataSize, len(data))
	if start > len(data) {
		start = len(data)
	}
	payload := make([]byte, 0, fileChunkHeader+end-start)
	payload = append(payload, id...)
	payload = binary.BigEndian.AppendUint32(payload, uint32(index))
	return append(payload, data[start:end]...), nil
}

// FileChunk is one decoded slice. Data aliases the decoded payload.
type FileChunk struct {
	ID    string
	Index int
	Data  []byte
}

// DecodeFileChunk parses a slice payload.
func DecodeFileChunk(payload []byte) (FileChunk, error) {
	if len(payload) < fileChunkHeader || len(payload) > MaxMeshPayloadSize {
		return FileChunk{}, fmt.Errorf("%w: slice size", ErrInvalidFilePacket)
	}
	return FileChunk{
		ID:    hex.EncodeToString(payload[:FileTransferIDSize]),
		Index: int(binary.BigEndian.Uint32(payload[FileTransferIDSize:fileChunkHeader])),
		Data:  payload[fileChunkHeader:],
	}, nil
}

// FileAssembly reassembles one incoming file in RAM.
type FileAssembly struct {
	Manifest FileManifest
	buffer   []byte
	received []bool
	count    int
	wiped    bool
}

// NewFileAssembly allocates the RAM buffer of a validated manifest.
func NewFileAssembly(manifest FileManifest) (*FileAssembly, error) {
	if err := manifest.validate(); err != nil {
		return nil, err
	}
	return &FileAssembly{
		Manifest: manifest,
		buffer:   make([]byte, manifest.Size),
		received: make([]bool, manifest.Chunks),
	}, nil
}

// Add stores one slice. Duplicates are ignored; a slice of the wrong size or
// index is rejected.
func (assembly *FileAssembly) Add(chunk FileChunk) error {
	if assembly.wiped {
		return fmt.Errorf("%w: transfer was wiped", ErrInvalidFilePacket)
	}
	if chunk.ID != assembly.Manifest.ID {
		return fmt.Errorf("%w: slice of another transfer", ErrInvalidFilePacket)
	}
	if chunk.Index < 0 || chunk.Index >= assembly.Manifest.Chunks {
		return fmt.Errorf("%w: slice index", ErrInvalidFilePacket)
	}
	start := chunk.Index * FileChunkDataSize
	want := min(FileChunkDataSize, assembly.Manifest.Size-start)
	if len(chunk.Data) != want {
		return fmt.Errorf("%w: slice %d has %d bytes, want %d", ErrInvalidFilePacket, chunk.Index, len(chunk.Data), want)
	}
	if assembly.received[chunk.Index] {
		return nil
	}
	copy(assembly.buffer[start:], chunk.Data)
	assembly.received[chunk.Index] = true
	assembly.count++
	return nil
}

// Received is the number of distinct slices stored so far.
func (assembly *FileAssembly) Received() int { return assembly.count }

// Complete reports whether every slice has arrived.
func (assembly *FileAssembly) Complete() bool {
	return !assembly.wiped && assembly.count == assembly.Manifest.Chunks
}

// Verify checks that every slice arrived and that the SHA-256 of the
// reassembled file matches the manifest.
func (assembly *FileAssembly) Verify() error {
	if assembly.wiped {
		return fmt.Errorf("%w: transfer was wiped", ErrInvalidFilePacket)
	}
	if !assembly.Complete() {
		return ErrFileIncomplete
	}
	want, err := hex.DecodeString(assembly.Manifest.SHA256)
	if err != nil {
		return ErrFileHashMismatch
	}
	digest := sha256.Sum256(assembly.buffer)
	if subtle.ConstantTimeCompare(digest[:], want) != 1 {
		return ErrFileHashMismatch
	}
	return nil
}

// Data returns the verified file. The slice aliases the RAM buffer, which
// Wipe overwrites.
func (assembly *FileAssembly) Data() ([]byte, error) {
	if err := assembly.Verify(); err != nil {
		return nil, err
	}
	return assembly.buffer, nil
}

// Wipe zeroes the RAM buffer and forgets every slice.
func (assembly *FileAssembly) Wipe() {
	if assembly == nil {
		return
	}
	clear(assembly.buffer)
	assembly.buffer = nil
	assembly.received = nil
	assembly.count = 0
	assembly.wiped = true
}
