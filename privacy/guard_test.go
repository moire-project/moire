package privacy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func newMarkedDirectory(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "moire-data")
	if err := PrepareDataDirectory(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func guardShape(t *testing.T, dir string) map[string]int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, accessGuardFile))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	shape := map[string]int{"size": len(raw)}
	for key, value := range fields {
		if text, ok := value.(string); ok {
			shape[key] = len(text)
		} else {
			shape[key] = -1
		}
	}
	return shape
}

func TestAccessGuardDoesNotRevealWhetherDuressIsConfigured(t *testing.T) {
	unconfigured := newMarkedDirectory(t)
	if err := EnsureAccessGuard(unconfigured); err != nil {
		t.Fatal(err)
	}
	configured := newMarkedDirectory(t)
	if err := EnsureAccessGuard(configured); err != nil {
		t.Fatal(err)
	}
	if err := SetDuressPassword(configured, "duress password 123", DecoySettings{ProfileName: "Ana", Contacts: []string{"Mama"}}); err != nil {
		t.Fatal(err)
	}
	a, b := guardShape(t, unconfigured), guardShape(t, configured)
	for key, value := range a {
		if b[key] != value {
			t.Fatalf("guard field %q differs: unconfigured %d, configured %d", key, value, b[key])
		}
	}
	info, err := os.Stat(filepath.Join(configured, accessGuardFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("guard permissions = %v, want 0600", info.Mode().Perm())
	}
	if _, matched, err := MatchDuressPassword(unconfigured, "duress password 123"); err != nil || matched {
		t.Fatalf("unconfigured guard matched: %v %v", matched, err)
	}
}

func TestDuressPasswordMatchesAndCarriesDecoySettings(t *testing.T) {
	dir := newMarkedDirectory(t)
	if err := SetDuressPassword(dir, "short", DecoySettings{}); err == nil {
		t.Fatal("a short duress password was accepted")
	}
	if err := SetDuressPassword(dir, "duress password 123", DecoySettings{ProfileName: " Ana ", Contacts: []string{"Mama", " ", "Ion"}}); err != nil {
		t.Fatal(err)
	}
	settings, matched, err := MatchDuressPassword(dir, "duress password 123")
	if err != nil || !matched {
		t.Fatalf("duress password did not match: %v %v", matched, err)
	}
	if settings.ProfileName != "Ana" || len(settings.Contacts) != 2 || settings.Contacts[0] != "Mama" || settings.Contacts[1] != "Ion" {
		t.Fatalf("settings = %+v", settings)
	}
	for _, wrong := range []string{"", "duress password 124", "Duress password 123"} {
		if _, matched, err := MatchDuressPassword(dir, wrong); err != nil || matched {
			t.Fatalf("%q matched: %v %v", wrong, matched, err)
		}
	}
	if err := SetDuressPassword(dir, "duress password 123", DecoySettings{Contacts: []string{"a", "b", "c"}}); err == nil {
		t.Fatal("more than two decoy contacts were accepted")
	}
	defaults, matched, err := func() (DecoySettings, bool, error) {
		if err := SetDuressPassword(dir, "duress password 456", DecoySettings{}); err != nil {
			return DecoySettings{}, false, err
		}
		return MatchDuressPassword(dir, "duress password 456")
	}()
	if err != nil || !matched || defaults.ProfileName == "" || len(defaults.Contacts) == 0 {
		t.Fatalf("defaults = %+v %v %v", defaults, matched, err)
	}
}

func TestEraseForDuressKeepsOnlyInstallationFiles(t *testing.T) {
	dir := newMarkedDirectory(t)
	for _, name := range []string{"SALT", "ui.globals", "panic-password.json", "cover-traffic", "tor-socks5-proxy", ".moire-instance.lock"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("secret"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := EnsureAccessGuard(dir); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"profiles/abc", "databases", "tor"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "profiles/abc/db"), []byte("keys"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tor/cached-consensus"), []byte("tor"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := EraseForDuress(dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	want := []string{".moire-data", ".moire-instance.lock", "cover-traffic", "tor", "tor-socks5-proxy"}
	if len(names) != len(want) {
		t.Fatalf("left after duress: %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("left after duress: %v, want %v", names, want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "tor/cached-consensus")); err != nil {
		t.Fatalf("Tor state was not kept: %v", err)
	}
}

func TestEraseForDuressRefusesUnmarkedDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "important"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := EraseForDuress(dir); err == nil {
		t.Fatal("an unmarked directory was erased")
	}
	if _, err := os.Stat(filepath.Join(dir, "important")); err != nil {
		t.Fatal("unmarked directory content was touched")
	}
}
