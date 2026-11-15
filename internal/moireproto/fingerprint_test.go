package moireproto

import (
	"regexp"
	"testing"
)

func TestSafetyNumberIsSymmetricAndNumeric(t *testing.T) {
	first, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	second, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	firstKey, err := first.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	secondKey, err := second.PublicKey()
	if err != nil {
		t.Fatal(err)
	}

	forward, err := SafetyNumber(firstKey, secondKey)
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := SafetyNumber(secondKey, firstKey)
	if err != nil {
		t.Fatal(err)
	}
	if forward != reversed {
		t.Fatalf("safety numbers differ by participant order: %q != %q", forward, reversed)
	}
	if !regexp.MustCompile(`^[0-9]{5}( [0-9]{5}){3}$`).MatchString(forward) {
		t.Fatalf("unexpected safety number format: %q", forward)
	}

	third, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	thirdKey, err := third.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	changed, err := SafetyNumber(firstKey, thirdKey)
	if err != nil {
		t.Fatal(err)
	}
	if changed == forward {
		t.Fatal("changing a participant key did not change the safety number")
	}
}
