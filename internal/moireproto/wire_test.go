package moireproto

import (
	"bytes"
	"encoding/base64"
	"math"
	"testing"
)

// shannonEntropy returns the entropy of data in bits per byte.
func shannonEntropy(counts *[256]float64, total float64) float64 {
	entropy := 0.0
	for _, count := range counts {
		if count > 0 {
			p := count / total
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// What an observer of the Cwtch stream sees: every envelope is exactly
// MeshEnvelopeSize characters of base64, and every decoded byte, from the
// first to the last (header included), is indistinguishable from uniform
// random bytes. Messages (of any length) cannot be told apart from chaff by
// size, shape or byte statistics.
func TestWireEnvelopesAreUniformHighEntropyAndTypeBlind(t *testing.T) {
	pair := newMeshPair(t)
	var messageCounts, chaffCounts [256]float64
	var messageTotal, chaffTotal float64
	// Per-position counts over the header region: a plaintext field (a
	// version byte, a counter, a key with structure) shows up as a position
	// whose value barely varies across envelopes.
	positionValues := make([]map[byte]bool, meshHeaderSize)
	for i := range positionValues {
		positionValues[i] = map[byte]bool{}
	}
	seen := map[string]bool{}
	for i := 0; i < 400; i++ {
		var envelope []byte
		var err error
		isChaff := i%2 == 1
		if isChaff {
			envelope, err = pair.initiator.Seal(ChaffPacket, nil)
		} else {
			// Lengths from 1 byte to the maximum: size must never leak.
			size := 1 + (i*37)%MaxMeshPayloadSize
			envelope, err = pair.initiator.Seal(MessagePacket, bytes.Repeat([]byte("A"), size))
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(envelope) != MeshEnvelopeSize || MeshEnvelopeSize != 6144 {
			t.Fatalf("envelope %d is %d bytes, want exactly 6144", i, len(envelope))
		}
		if !LooksLikeMeshEnvelope(envelope) {
			t.Fatalf("envelope %d is not pure base64", i)
		}
		if seen[string(envelope)] {
			t.Fatal("two envelopes are identical")
		}
		seen[string(envelope)] = true
		body, err := base64.StdEncoding.DecodeString(string(envelope))
		if err != nil || len(body) != meshBinarySize {
			t.Fatalf("envelope %d body is not %d bytes of base64: %v", i, meshBinarySize, err)
		}
		if bytes.Contains(body, bytes.Repeat([]byte("A"), 16)) {
			t.Fatal("plaintext visible in an envelope")
		}
		for j, b := range body {
			if j < meshHeaderSize {
				positionValues[j][b] = true
			}
			if isChaff {
				chaffCounts[b]++
				chaffTotal++
			} else {
				messageCounts[b]++
				messageTotal++
			}
		}
	}
	// ~900 KiB per class, header included: uniform data scores > 7.999.
	for name, entropy := range map[string]float64{
		"messages": shannonEntropy(&messageCounts, messageTotal),
		"chaff":    shannonEntropy(&chaffCounts, chaffTotal),
	} {
		if entropy < 7.995 {
			t.Fatalf("%s envelopes have %.4f bits/byte; every byte must look uniform", name, entropy)
		}
	}
	// 400 uniform samples of one byte take ~200 distinct values; a plaintext
	// field (version, counters, X25519 key of one epoch) takes very few.
	for position, values := range positionValues {
		if len(values) < 120 {
			t.Fatalf("header byte %d took only %d distinct values over 400 envelopes", position, len(values))
		}
	}
	// Two-sample chi-square (255 degrees of freedom) over whole envelopes:
	// the byte distributions of messages and chaff must be statistically the
	// same. 360 is far beyond the 99.99th percentile (~337).
	chi := 0.0
	for b := 0; b < 256; b++ {
		m, c := messageCounts[b], chaffCounts[b]
		if m+c == 0 {
			continue
		}
		chi += (m - c) * (m - c) / (m + c) // equal sample sizes
	}
	if chi > 360 {
		t.Fatalf("messages and chaff differ statistically (chi-square %.1f)", chi)
	}
	// The receiver still tells them apart, from inside the ciphertext only
	// (fresh pair: the 400 undelivered envelopes exceed the skipped-key bound).
	fresh := newMeshPair(t)
	chaff, _ := fresh.initiator.Seal(ChaffPacket, nil)
	message := mustSeal(t, fresh.initiator, "real")
	if kind, _, err := fresh.responder.Open(chaff); err != nil || kind != ChaffPacket {
		t.Fatalf("chaff opened as %v, %v", kind, err)
	}
	if kind, body, err := fresh.responder.Open(message); err != nil || kind != MessagePacket || string(body) != "real" {
		t.Fatalf("message opened as %v %q, %v", kind, body, err)
	}
}
