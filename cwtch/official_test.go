package cwtch

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	cwtchapp "cwtch.im/cwtch/app"
	"cwtch.im/cwtch/settings"
	"git.openprivacy.ca/openprivacy/connectivity"
)

func TestOfficialCoreRejectsCwtchDefaultPassword(t *testing.T) {
	core := &officialCore{}
	_, err := core.CreateProfile(
		context.Background(),
		"Alice",
		cwtchapp.DefactoPasswordForUnencryptedProfiles,
	)
	if err == nil {
		t.Fatal("Cwtch default password was accepted for a profile")
	}
}

func TestNativeCwtchProfilesPersistEncryptedAndRequirePassword(t *testing.T) {
	root := t.TempDir()
	password := "correct horse battery staple"
	firstApp, firstACN := newLocalApplication(t, root)
	profileID := firstApp.CreateProfile("Private profile name", password, false)
	if profileID == "" {
		t.Fatal("Cwtch did not create an encrypted profile")
	}
	profile := firstApp.GetPeer(profileID)
	if profile == nil {
		t.Fatal("Cwtch did not register the created profile")
	}
	if !profile.CheckPassword(password) {
		t.Fatal("Cwtch rejected the profile's correct password")
	}
	if profile.CheckPassword("wrong password") {
		t.Fatal("Cwtch accepted an incorrect profile password")
	}

	entries, err := os.ReadDir(filepath.Join(root, "profiles"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("profile storage entries = %d, want one profile directory", len(entries))
	}
	database, err := os.ReadFile(filepath.Join(root, "profiles", entries[0].Name(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(database, []byte("SQLite format 3\x00")) {
		t.Fatal("Cwtch profile database has a plaintext SQLite header")
	}

	firstApp.Shutdown()
	firstACN.Close()
	secondApp, secondACN := newLocalApplication(t, root)
	secondApp.LoadProfiles("wrong password")
	if loaded := secondApp.ListAllProfiles(); len(loaded) != 0 {
		t.Fatalf("loaded %d profiles with an incorrect password", len(loaded))
	}
	secondApp.Shutdown()
	secondACN.Close()

	thirdApp, thirdACN := newLocalApplication(t, root)
	thirdApp.LoadProfiles(password)
	loaded := thirdApp.ListAllProfiles()
	if len(loaded) != 1 || loaded[0] != profileID {
		t.Fatalf("loaded profiles = %v, want [%s]", loaded, profileID)
	}
	thirdApp.Shutdown()
	thirdACN.Close()
}

func newLocalApplication(t *testing.T, root string) (cwtchapp.Application, connectivity.ACN) {
	t.Helper()
	globalSettings, err := settings.InitGlobalSettingsFile(root, cwtchapp.DefactoPasswordForUnencryptedProfiles)
	if err != nil {
		t.Fatal(err)
	}
	acn := connectivity.NewLocalACN()
	return cwtchapp.NewApp(acn, root, globalSettings), acn
}
