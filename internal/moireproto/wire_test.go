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
// MeshEnvelopeSize bytes with the same prefix, its body is indistinguishable
// from uniform random bytes, and messages (of any length) cannot be told
// apart from chaff by size, prefix or byte statistics.
func TestWireEnvelopesAreUniformHighEntropyAndTypeBlind(t *testing.T) {
	pair := newMeshPair(t)
	var messageCounts, chaffCounts, fullMessage, fullChaff [256]float64
	var messageTotal, chaffTotal float64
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
		if !bytes.HasPrefix(envelope, []byte(MeshEnvelopePrefix)) {
			t.Fatalf("envelope %d lacks the fixed prefix", i)
		}
		if seen[string(envelope)] {
			t.Fatal("two envelopes are identical")
		}
		seen[string(envelope)] = true
		body, err := base64.StdEncoding.DecodeString(string(envelope[len(MeshEnvelopePrefix):]))
		if err != nil {
			t.Fatalf("envelope %d body is not plain base64: %v", i, err)
		}
		if bytes.Contains(body, bytes.Repeat([]byte("A"), 16)) {
			t.Fatal("plaintext visible in an envelope")
		}
		// The ratchet header (hybrid public key, KEM ciphertext, counters)
		// is authenticated but not encrypted, like a Signal Double Ratchet
		// without header encryption; ML-KEM keys are not byte-uniform. The
		// entropy check covers the AES-GCM ciphertext; the type-blindness
		// check below covers the whole envelope.
		for j, b := range body {
			if isChaff {
				fullChaff[b]++
			} else {
				fullMessage[b]++
			}
			if j < meshHeaderSize {
				continue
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
	// ~900 KiB per class: uniform data scores > 7.999 bits/byte.
	for name, entropy := range map[string]float64{
		"messages": shannonEntropy(&messageCounts, messageTotal),
		"chaff":    shannonEntropy(&chaffCounts, chaffTotal),
	} {
		if entropy < 7.995 {
			t.Fatalf("%s envelopes have %.4f bits/byte; ciphertext must look uniform", name, entropy)
		}
	}
	// Two-sample chi-square (255 degrees of freedom) over whole envelopes,
	// header included: the byte distributions of messages and chaff must be
	// statistically the same. 360 is far beyond the 99.99th percentile (~337).
	chi := 0.0
	for b := 0; b < 256; b++ {
		m, c := fullMessage[b], fullChaff[b]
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
