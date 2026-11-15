package privacy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPanicPasswordVerifierUsesConfiguredSecret(t *testing.T) {
	dataDirectory := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDirectory, 0700); err != nil {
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
	if err := os.Mkdir(dataDirectory, 0700); err != nil {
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
	if err := NukeDataDirectory(t.TempDir()); err == nil {
		t.Fatal("nuke accepted a directory not named data")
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
	if err := os.Mkdir(dataDirectory, 0700); err != nil {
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
	if len(entries) != 0 {
		t.Fatal("data directory changed after rejecting the symlinked path")
	}
}
