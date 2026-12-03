package privacy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDecoyDirectoriesAreSealedInTheGuard(t *testing.T) {
	dir := newMarkedDirectory(t)
	if err := EnsureAccessGuard(dir); err != nil {
		t.Fatal(err)
	}
	unconfigured := guardShape(t, dir)
	directories := []string{strings.Repeat("a1", 32), strings.Repeat("b2", 32), strings.Repeat("c3", 32)}
	if err := SetDuressPassword(dir, "duress password 123", DecoySettings{
		ProfileName: "Ana", Contacts: []string{"Mama", "Ion"}, Directories: directories,
	}); err != nil {
		t.Fatal(err)
	}
	// Same shape as an unconfigured guard; the names never appear in clear.
	for key, value := range guardShape(t, dir) {
		if unconfigured[key] != value {
			t.Fatalf("guard field %q changed size", key)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(dir, accessGuardFile))
	for _, name := range directories {
		if strings.Contains(string(raw), name) {
			t.Fatal("decoy directory stored in the clear")
		}
	}
	settings, matched, err := MatchDuressPassword(dir, "duress password 123")
	if err != nil || !matched || len(settings.Directories) != 3 || settings.Directories[2] != directories[2] {
		t.Fatalf("sealed directories = %+v %v %v", settings, matched, err)
	}
	for _, bad := range [][]string{
		{"../escape"}, {"a/b"}, {""}, {"x", "y", "z", "w"},
	} {
		if _, err := (DecoySettings{Directories: bad}).Normalize(); err == nil {
			t.Fatalf("directories %q accepted", bad)
		}
	}
}

func TestQuarantineMovesEverythingButTheDecoyAndIsErased(t *testing.T) {
	dir := newMarkedDirectory(t)
	if err := EnsureAccessGuard(dir); err != nil {
		t.Fatal(err)
	}
	writeTree(t, dir, map[string]string{
		"profiles/realroot/db":        "real secret root",
		"profiles/realsub/db":         "real secret sub",
		"profiles/decoyroot/db":       "decoy root",
		"profiles/decoysub/db":        "decoy sub",
		"databases/x":                 "real",
		"panic-password.json":         "{}",
		"SALT":                        "salt",
		"tor/state":                   "tor",
		"tor-socks5-proxy":            "127.0.0.1:9050",
		".moire-instance.lock":        "",
		"profiles/realsub/moire-mesh": "session",
	})
	quarantine, err := QuarantineForDuress(dir, []string{"decoyroot", "decoysub"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(filepath.Base(quarantine), quarantinePrefix) || filepath.Dir(quarantine) != dir {
		t.Fatalf("quarantine at %s", quarantine)
	}
	for _, gone := range []string{"profiles/realroot", "profiles/realsub", "databases", "panic-password.json", "SALT", accessGuardFile} {
		if _, err := os.Lstat(filepath.Join(dir, gone)); !os.IsNotExist(err) {
			t.Fatalf("%s is still reachable after quarantine: %v", gone, err)
		}
	}
	for _, kept := range []string{"profiles/decoyroot/db", "profiles/decoysub/db", "tor/state", "tor-socks5-proxy", ".moire-instance.lock", dataDirectoryMarker} {
		if _, err := os.Lstat(filepath.Join(dir, kept)); err != nil {
			t.Fatalf("%s was not kept: %v", kept, err)
		}
	}
	if err := EraseQuarantine(quarantine); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(quarantine); !os.IsNotExist(err) {
		t.Fatal("quarantine survived its erasure")
	}
	// Erasing only ever targets a quarantine.
	if err := EraseQuarantine(filepath.Join(dir, "profiles")); err == nil {
		t.Fatal("EraseQuarantine accepted a non-quarantine directory")
	}
	if _, err := QuarantineForDuress(dir, []string{"../tor"}); err == nil {
		t.Fatal("an invalid keep entry was accepted")
	}
}

func TestLeftoverQuarantineIsErasedAtStartup(t *testing.T) {
	dir := newMarkedDirectory(t)
	writeTree(t, dir, map[string]string{"profiles/realroot/db": "interrupted secret"})
	quarantine, err := QuarantineForDuress(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Power loss here: the quarantine is still on disk.
	if _, err := os.Stat(filepath.Join(quarantine, "profile-realroot", "db")); err != nil {
		t.Fatal(err)
	}
	if err := EraseLeftoverQuarantines(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(quarantine); !os.IsNotExist(err) {
		t.Fatal("leftover quarantine survived start-up")
	}
	// EraseForDuressKeeping keeps exactly the listed profiles.
	writeTree(t, dir, map[string]string{"profiles/a/db": "a", "profiles/b/db": "b", "SALT": "s"})
	if err := EraseForDuressKeeping(dir, []string{"b"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "profiles", "a")); !os.IsNotExist(err) {
		t.Fatal("unlisted profile survived")
	}
	if _, err := os.Lstat(filepath.Join(dir, "profiles", "b", "db")); err != nil {
		t.Fatal("listed profile was erased")
	}
}
