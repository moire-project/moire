package moireproto

import (
	"bytes"
	"crypto/rand"
	"errors"
	mathrand "math/rand/v2"
	"strings"
	"testing"
)

func randomFile(t *testing.T, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	return data
}

func sliceAll(t *testing.T, manifest FileManifest, data []byte) [][]byte {
	t.Helper()
	var slices [][]byte
	for index := 0; index < manifest.Chunks; index++ {
		payload, err := EncodeFileChunk(manifest, data, index)
		if err != nil {
			t.Fatal(err)
		}
		if len(payload) > MaxMeshPayloadSize {
			t.Fatalf("slice %d payload %d exceeds one envelope", index, len(payload))
		}
		slices = append(slices, payload)
	}
	return slices
}

func TestFileChunkingAndReassembly(t *testing.T) {
	for _, size := range []int{0, 1, FileChunkDataSize - 1, FileChunkDataSize, FileChunkDataSize + 1, 5*FileChunkDataSize + 17, 300_000} {
		data := randomFile(t, size)
		manifest, err := NewFileManifest("report.pdf", data)
		if err != nil {
			t.Fatal(err)
		}
		if manifest.Chunks != FileChunkCount(size) {
			t.Fatalf("size %d: %d slices", size, manifest.Chunks)
		}
		encoded, err := manifest.Encode()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := DecodeFileManifest(encoded)
		if err != nil || decoded != manifest {
			t.Fatalf("manifest round trip: %+v %v", decoded, err)
		}
		assembly, err := NewFileAssembly(decoded)
		if err != nil {
			t.Fatal(err)
		}
		slices := sliceAll(t, manifest, data)
		mathrand.Shuffle(len(slices), func(i, j int) { slices[i], slices[j] = slices[j], slices[i] })
		for _, payload := range slices {
			chunk, err := DecodeFileChunk(payload)
			if err != nil {
				t.Fatal(err)
			}
			if err := assembly.Add(chunk); err != nil {
				t.Fatalf("size %d: %v", size, err)
			}
			// Duplicates are harmless.
			if err := assembly.Add(chunk); err != nil {
				t.Fatal(err)
			}
		}
		got, err := assembly.Data()
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("size %d: reassembled file differs", size)
		}
		assembly.Wipe()
		if !bytes.Equal(got, make([]byte, len(got))) {
			t.Fatal("Wipe left file bytes in RAM")
		}
		if _, err := assembly.Data(); err == nil {
			t.Fatal("wiped assembly still returns data")
		}
	}
}

func TestFileAssemblyRejectsMissingSliceAndWrongHash(t *testing.T) {
	data := randomFile(t, 4*FileChunkDataSize+10)
	manifest, _ := NewFileManifest("track.gpx", data)
	slices := sliceAll(t, manifest, data)

	// One slice missing.
	assembly, _ := NewFileAssembly(manifest)
	for index, payload := range slices {
		if index == 2 {
			continue
		}
		chunk, _ := DecodeFileChunk(payload)
		if err := assembly.Add(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if assembly.Complete() {
		t.Fatal("assembly with a missing slice reported complete")
	}
	if _, err := assembly.Data(); !errors.Is(err, ErrFileIncomplete) {
		t.Fatalf("missing slice: %v, want ErrFileIncomplete", err)
	}

	// All slices, but one byte altered by the sender (manifest hash differs).
	forged := append([]byte(nil), data...)
	forged[FileChunkDataSize+3] ^= 1
	assembly, _ = NewFileAssembly(manifest)
	for _, payload := range sliceAll(t, manifest, forged) {
		chunk, _ := DecodeFileChunk(payload)
		_ = assembly.Add(chunk)
	}
	if _, err := assembly.Data(); !errors.Is(err, ErrFileHashMismatch) {
		t.Fatalf("altered file: %v, want ErrFileHashMismatch", err)
	}

	// A manifest with another hash.
	wrong := manifest
	wrong.SHA256 = strings.Repeat("0", 64)
	assembly, _ = NewFileAssembly(wrong)
	for _, payload := range slices {
		chunk, _ := DecodeFileChunk(payload)
		_ = assembly.Add(chunk)
	}
	if err := assembly.Verify(); !errors.Is(err, ErrFileHashMismatch) {
		t.Fatalf("wrong manifest hash: %v", err)
	}

	// Slices of the wrong size, index or transfer are refused.
	assembly, _ = NewFileAssembly(manifest)
	good, _ := DecodeFileChunk(slices[0])
	for name, chunk := range map[string]FileChunk{
		"short":           {ID: good.ID, Index: 0, Data: good.Data[:10]},
		"index too large": {ID: good.ID, Index: manifest.Chunks, Data: good.Data},
		"negative index":  {ID: good.ID, Index: -1, Data: good.Data},
		"other transfer":  {ID: strings.Repeat("ab", FileTransferIDSize), Index: 0, Data: good.Data},
	} {
		if err := assembly.Add(chunk); err == nil {
			t.Fatalf("%s slice accepted", name)
		}
	}
}

func TestFileManifestValidation(t *testing.T) {
	for _, name := range []string{"a.zip", "b.PDF", "c.png", "d.jpg", "e.jpeg", "f.gpx", "g.txt", "h.mcase"} {
		if _, err := NewFileManifest(name, []byte("x")); err != nil {
			t.Fatalf("%s rejected: %v", name, err)
		}
	}
	for _, name := range []string{"run.exe", "script.sh", "noext", ".hidden.txt", "", "..", "a\x00.txt", "x.txt.exe"} {
		if _, err := NewFileManifest(name, []byte("x")); err == nil {
			t.Fatalf("%q accepted", name)
		}
	}
	// Paths are reduced to their base name.
	manifest, err := NewFileManifest("../../etc/notes.txt", []byte("x"))
	if err != nil || manifest.Name != "notes.txt" {
		t.Fatalf("path name: %q %v", manifest.Name, err)
	}
	manifest, err = NewFileManifest(`D:\exports\map.gpx`, []byte("x"))
	if err != nil || manifest.Name != "map.gpx" {
		t.Fatalf("windows path name: %q %v", manifest.Name, err)
	}
	if _, err := NewFileManifest("big.zip", make([]byte, MaxFileSize+1)); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("oversized file: %v", err)
	}
	// A hostile manifest: path in the name, wrong slice count, huge size.
	good, _ := NewFileManifest("ok.txt", []byte("hello"))
	for name, mutate := range map[string]func(*FileManifest){
		"path name":   func(m *FileManifest) { m.Name = "../ok.txt" },
		"slice count": func(m *FileManifest) { m.Chunks = 7 },
		"huge":        func(m *FileManifest) { m.Size = MaxFileSize + 1; m.Chunks = FileChunkCount(m.Size) },
		"bad hash":    func(m *FileManifest) { m.SHA256 = "zz" },
		"bad id":      func(m *FileManifest) { m.ID = "00" },
		"version":     func(m *FileManifest) { m.Version = 9 },
		"executable":  func(m *FileManifest) { m.Name = "ok.exe" },
	} {
		bad := good
		mutate(&bad)
		encoded, _ := bad.Encode()
		if _, err := DecodeFileManifest(encoded); err == nil {
			t.Fatalf("%s manifest accepted", name)
		}
	}
}

// Integration: a file travels as Key Mesh envelopes of exactly 6144
// characters, opens on the other side, and is verified before use.
func TestFileTransferOverKeyMesh(t *testing.T) {
	pair := newMeshPair(t)
	data := randomFile(t, 40*FileChunkDataSize+123)
	manifest, err := NewFileManifest("case.mcase", data)
	if err != nil {
		t.Fatal(err)
	}
	manifestPayload, _ := manifest.Encode()
	var envelopes [][]byte
	seal := func(packetType PacketType, payload []byte) {
		envelope, err := pair.initiator.Seal(packetType, payload)
		if err != nil {
			t.Fatal(err)
		}
		if len(envelope) != MeshEnvelopeSize || !LooksLikeMeshEnvelope(envelope) {
			t.Fatalf("file envelope is %d characters", len(envelope))
		}
		if bytes.Contains(envelope, []byte("case.mcase")) || bytes.Contains(envelope, []byte(manifest.SHA256[:16])) {
			t.Fatal("file metadata visible in an envelope")
		}
		envelopes = append(envelopes, envelope)
	}
	seal(FileManifestPacket, manifestPayload)
	for _, payload := range sliceAll(t, manifest, data) {
		seal(FileChunkPacket, payload)
	}
	if len(envelopes) != manifest.Chunks+1 {
		t.Fatalf("%d envelopes for %d slices", len(envelopes), manifest.Chunks)
	}
	// Mild reordering of the slices (the manifest stays first).
	for i := 1; i+1 < len(envelopes); i += 7 {
		envelopes[i], envelopes[i+1] = envelopes[i+1], envelopes[i]
	}
	var assembly *FileAssembly
	for _, envelope := range envelopes {
		packetType, payload, err := pair.responder.Open(envelope)
		if err != nil {
			t.Fatal(err)
		}
		switch packetType {
		case FileManifestPacket:
			received, err := DecodeFileManifest(payload)
			if err != nil {
				t.Fatal(err)
			}
			if assembly, err = NewFileAssembly(received); err != nil {
				t.Fatal(err)
			}
		case FileChunkPacket:
			chunk, err := DecodeFileChunk(payload)
			if err != nil {
				t.Fatal(err)
			}
			if err := assembly.Add(chunk); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatalf("unexpected packet %s", packetType)
		}
	}
	got, err := assembly.Data()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("file over Key Mesh: %v", err)
	}
	assembly.Wipe()
}
