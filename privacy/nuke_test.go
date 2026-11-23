package privacy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPanicPasswordVerifierUsesConfiguredSecret(t *testing.T) {
	// Any directory name works once MOIRÉ has prepared (marked) it.
	dataDirectory := filepath.Join(t.TempDir(), "instance-two")
	if err := PrepareDataDirectory(dataDirectory); err != nil {
		t.Fatal(err)
	}
	if err := SetPanicPassword(dataDirectory, "correct-panic-password"); err != nil {
		t.Fatal(err)
	}
	if matched, err := MatchesPanicPassword(dataDirectory, "wrong-password"); err != nil || matched {
		t.Fatalf("wrong password match = %t, error = %v", matched, err)
	}
	if matched, err := MatchesPanicPassword(dataDirectory, "correct-panic-password"); err != nil || !matched {
		t.Fatalf("configured password match = %t, error = %v", matched, err)
	}
	info, err := os.Stat(filepath.Join(dataDirectory, panicPasswordFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("verifier permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestNukeDataDirectoryRemovesContentsWithoutFollowingSymlinks(t *testing.T) {
	parent := t.TempDir()
	dataDirectory := filepath.Join(parent, "data")
	if err := PrepareDataDirectory(dataDirectory); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(dataDirectory, "profiles", "profile-1")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "db"), []byte("encrypted profile data"), 0600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside.txt")
	if err := os.WriteFile(outside, []byte("keep me"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dataDirectory, "external-link")); err != nil {
		t.Fatal(err)
	}

	if err := NukeDataDirectory(dataDirectory); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dataDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("data directory has %d entries after nuke, want 0", len(entries))
	}
	if contents, err := os.ReadFile(outside); err != nil || string(contents) != "keep me" {
		t.Fatalf("external symlink target changed: contents=%q, error=%v", contents, err)
	}
}

func TestNukeDataDirectoryRejectsUnsafeTargets(t *testing.T) {
	unmarked := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(unmarked, 0700); err != nil {
		t.Fatal(err)
	}
	if err := NukeDataDirectory(unmarked); err == nil {
		t.Fatal("nuke accepted a directory MOIRÉ did not create")
	}
	if _, err := MatchesPanicPassword(unmarked, "any password"); err == nil {
		t.Fatal("panic check accepted a directory MOIRÉ did not create")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := NukeDataDirectory(home); err == nil {
		t.Fatal("nuke accepted the user home directory")
	}
}

func TestNukeDataDirectoryRejectsSymlinkedParentPath(t *testing.T) {
	root := t.TempDir()
	dataDirectory := filepath.Join(root, "data")
	if err := PrepareDataDirectory(dataDirectory); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}

	if err := NukeDataDirectory(filepath.Join(alias, "data")); err == nil {
		t.Fatal("nuke accepted a data directory reached through a symbolic link")
	}
	entries, err := os.ReadDir(dataDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != dataDirectoryMarker {
		t.Fatal("data directory changed after rejecting the symlinked path")
	}
}

func TestPrepareDataDirectoryRefusesForeignDirectories(t *testing.T) {
	foreign := t.TempDir()
	if err := os.WriteFile(filepath.Join(foreign, "thesis.odt"), []byte("not MOIRÉ data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareDataDirectory(foreign); err == nil {
		t.Fatal("a directory with unrelated files was adopted as a data directory")
	}
	if err := NukeDataDirectory(foreign); err == nil {
		t.Fatal("nuke accepted a directory with unrelated files")
	}
	if _, err := os.Stat(filepath.Join(foreign, "thesis.odt")); err != nil {
		t.Fatal("unrelated file was touched")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	for _, unsafe := range []string{home, filepath.Dir(home), string(filepath.Separator)} {
		if err := PrepareDataDirectory(unsafe); err == nil {
			t.Fatalf("%q was accepted as a data directory", unsafe)
		}
	}
	// A pre-marker MOIRÉ directory (only MOIRÉ entries) is adopted.
	legacy := t.TempDir()
	for _, name := range []string{"profiles", "tor"} {
		if err := os.Mkdir(filepath.Join(legacy, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(legacy, "SALT"), []byte("salt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareDataDirectory(legacy); err != nil {
		t.Fatalf("existing MOIRÉ directory was not adopted: %v", err)
	}
}

func TestMigrateLegacyDataDirectoryLeavesFlutterAssets(t *testing.T) {
	t.Setenv("MOIRE_DATA_DIR", "")
	bundle := t.TempDir()
	legacy := filepath.Join(bundle, "data")
	for _, directory := range []string{"flutter_assets", "profiles/abc", "tor"} {
		if err := os.MkdirAll(filepath.Join(legacy, directory), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{
		"icudtl.dat":           "flutter",
		"SALT":                 "salt",
		"tor-socks5-proxy":     "127.0.0.1:9050\n",
		"profiles/abc/db":      "encrypted",
		".moire-instance.lock": "",
	} {
		if err := os.WriteFile(filepath.Join(legacy, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	executable := filepath.Join(bundle, "moire-bridge")
	if err := MigrateLegacyDataDirectory(executable); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(bundle, DefaultDataDirectoryName)
	for _, moved := range []string{"profiles/abc/db", "tor", "SALT", "tor-socks5-proxy", dataDirectoryMarker} {
		if _, err := os.Stat(filepath.Join(target, moved)); err != nil {
			t.Fatalf("%s was not migrated: %v", moved, err)
		}
	}
	entries, err := os.ReadDir(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, entry := range entries {
		left = append(left, entry.Name())
	}
	if len(left) != 2 || left[0] != "flutter_assets" || left[1] != "icudtl.dat" {
		t.Fatalf("legacy directory after migration = %v, want only Flutter assets", left)
	}
	// Idempotent.
	if err := MigrateLegacyDataDirectory(executable); err != nil {
		t.Fatal(err)
	}
}
