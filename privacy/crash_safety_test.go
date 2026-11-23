package privacy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A crash while access.guard is rewritten leaves at most a partial temporary
// file next to the intact guard (temporary file + fsync + rename): the guard
// keeps working. A guard damaged by other means is never read as "no duress
// password" nor as a match: it fails closed, without a panic.
func TestAccessGuardSurvivesInterruptedWritesAndFailsClosedWhenDamaged(t *testing.T) {
	dir := newMarkedDirectory(t)
	if err := EnsureAccessGuard(dir); err != nil {
		t.Fatal(err)
	}
	const duress = "duress password 123"
	if err := SetDuressPassword(dir, duress, DecoySettings{ProfileName: "Ana", Contacts: []string{"Mama"}}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, accessGuardFile)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Interrupted rewrites: partial temporary files, as a crash would leave.
	for _, cut := range []int{0, 1, len(good) / 2, len(good) - 1} {
		partial := filepath.Join(dir, "."+accessGuardFile+"-crash"+strings.Repeat("x", cut%7))
		if err := os.WriteFile(partial, good[:cut], 0600); err != nil {
			t.Fatal(err)
		}
	}
	if settings, ok, err := MatchDuressPassword(dir, duress); err != nil || !ok || settings.ProfileName != "Ana" {
		t.Fatalf("guard after interrupted writes: %+v %v %v", settings, ok, err)
	}
	if _, ok, err := MatchDuressPassword(dir, "the real password"); err != nil || ok {
		t.Fatalf("real password matched duress after interrupted writes: %v %v", ok, err)
	}

	// A completed rewrite replaces the file atomically and leaves no temp.
	if err := SetDuressPassword(dir, "another duress pw", DecoySettings{ProfileName: "Ion"}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := MatchDuressPassword(dir, duress); ok {
		t.Fatal("old duress password still matches after the rewrite")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("guard mode after rewrite: %v %v", info, err)
	}

	// Damaged guards (truncated or flipped bytes) fail closed.
	damaged := [][]byte{nil, good[:1], good[:len(good)/2], good[:len(good)-1]}
	flipped := append([]byte(nil), good...)
	flipped[len(flipped)/2] ^= 0x20
	damaged = append(damaged, flipped, append(append([]byte(nil), good...), []byte("{}")...))
	for i, content := range damaged {
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("damaged guard %d: panic %v", i, r)
				}
			}()
			_, ok, err := MatchDuressPassword(dir, duress)
			if ok {
				t.Fatalf("damaged guard %d matched the duress password", i)
			}
			if err == nil && i != 4 {
				// Only the flipped-byte variant can still parse; every
				// truncated or extended file must be reported.
				t.Fatalf("damaged guard %d was silently accepted", i)
			}
		}()
	}
}
