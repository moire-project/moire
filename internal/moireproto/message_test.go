package moireproto

import (
	"testing"
	"time"
)

func TestExpiringMessagePayloadRoundTrip(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	encoded, expiresAt, err := EncodeMessagePayload("temporary", 30, now)
	if err != nil {
		t.Fatal(err)
	}
	body, decodedExpiry, err := DecodeMessagePayload(encoded, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if body != "temporary" || decodedExpiry != expiresAt {
		t.Fatalf("decoded = %q, %d; want %q, %d", body, decodedExpiry, "temporary", expiresAt)
	}
}

func TestExpiringMessagePayloadRejectsUnsupportedLifetime(t *testing.T) {
	if _, _, err := EncodeMessagePayload("temporary", 60, time.Now()); err == nil {
		t.Fatal("unsupported expiration lifetime was accepted")
	}
}

func TestDecodeMessagePayloadPreservesLegacyPlaintext(t *testing.T) {
	body, expiresAt, err := DecodeMessagePayload([]byte("legacy message"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if body != "legacy message" || expiresAt != 0 {
		t.Fatalf("decoded = %q, %d; want unchanged legacy message", body, expiresAt)
	}
}
