package mldsa_test

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/crypto/pqc/mldsa/mldsa44"
	"github.com/ethereum/go-ethereum/crypto/pqc/mldsa/mldsa65"
)

// TestMldsa44Sizes verifies the concrete key and signature sizes for mldsa44.
func TestMldsa44Sizes(t *testing.T) {
	t.Logf("mldsa44: pk=%d sk=%d sig=%d",
		mldsa44.PublicKeySize, mldsa44.PrivateKeySize, mldsa44.SignatureSize)

	if mldsa44.PublicKeySize != 1312 {
		t.Errorf("PublicKeySize: got %d want 1312", mldsa44.PublicKeySize)
	}
	if mldsa44.SignatureSize != 2420 {
		t.Errorf("SignatureSize: got %d want 2420", mldsa44.SignatureSize)
	}
}

// TestMldsa65Sizes verifies the concrete key and signature sizes for mldsa65.
func TestMldsa65Sizes(t *testing.T) {
	t.Logf("mldsa65: pk=%d sk=%d sig=%d",
		mldsa65.PublicKeySize, mldsa65.PrivateKeySize, mldsa65.SignatureSize)

	if mldsa65.PublicKeySize != 1952 {
		t.Errorf("PublicKeySize: got %d want 1952", mldsa65.PublicKeySize)
	}
	if mldsa65.SignatureSize != 3309 {
		t.Errorf("SignatureSize: got %d want 3309", mldsa65.SignatureSize)
	}
}

// TestMldsa44SignVerify exercises key generation, signing, and verification.
func TestMldsa44SignVerify(t *testing.T) {
	pk, sk, err := mldsa44.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	msg := []byte("purechain-mldsa44-test")
	sig := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(sk, msg, nil, false, sig); err != nil {
		t.Fatalf("SignTo: %v", err)
	}

	if !mldsa44.Verify(pk, msg, nil, sig) {
		t.Fatal("Verify failed")
	}

	// Tamper: flip one byte in the signature.
	tampered := make([]byte, len(sig))
	copy(tampered, sig)
	tampered[10] ^= 0xFF
	if mldsa44.Verify(pk, msg, nil, tampered) {
		t.Fatal("Verify should fail on tampered sig")
	}
}

// TestMldsa65SignVerify exercises key generation, signing, and verification.
func TestMldsa65SignVerify(t *testing.T) {
	pk, sk, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	msg := []byte("purechain-mldsa65-test")
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, msg, nil, false, sig); err != nil {
		t.Fatalf("SignTo: %v", err)
	}

	if !mldsa65.Verify(pk, msg, nil, sig) {
		t.Fatal("Verify failed")
	}
}

// TestMldsa44Determinism checks that two identical seeds yield equal keys and equal sigs.
func TestMldsa44Determinism(t *testing.T) {
	var seed [mldsa44.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}

	pk1, sk1 := mldsa44.NewKeyFromSeed(&seed)
	pk2, sk2 := mldsa44.NewKeyFromSeed(&seed)

	if !bytes.Equal(pk1.Bytes(), pk2.Bytes()) {
		t.Fatal("public keys from same seed differ")
	}

	msg := []byte("determinism-test")
	sig1 := make([]byte, mldsa44.SignatureSize)
	sig2 := make([]byte, mldsa44.SignatureSize)
	_ = mldsa44.SignTo(sk1, msg, nil, false, sig1)
	_ = mldsa44.SignTo(sk2, msg, nil, false, sig2)

	if !bytes.Equal(sig1, sig2) {
		t.Fatal("deterministic sigs from same key differ")
	}
}

// TestMldsa44CrossKeyReject verifies that a sig by key A does not verify under key B.
func TestMldsa44CrossKeyReject(t *testing.T) {
	pk1, sk1, _ := mldsa44.GenerateKey(nil)
	pk2, _, _ := mldsa44.GenerateKey(nil)

	msg := []byte("cross-key-test")
	sig := make([]byte, mldsa44.SignatureSize)
	_ = mldsa44.SignTo(sk1, msg, nil, false, sig)

	if mldsa44.Verify(pk2, msg, nil, sig) {
		t.Fatal("sig by key1 must not verify under key2")
	}
	_ = pk1
}

// TestMldsa44SeedRoundTrip checks Seed() and NewKeyFromSeed round-trip.
func TestMldsa44SeedRoundTrip(t *testing.T) {
	pk, sk, _ := mldsa44.GenerateKey(nil)
	seed := sk.Seed()
	if len(seed) != mldsa44.SeedSize {
		t.Fatalf("Seed length: got %d want %d", len(seed), mldsa44.SeedSize)
	}

	var s [mldsa44.SeedSize]byte
	copy(s[:], seed)
	pk2, _ := mldsa44.NewKeyFromSeed(&s)

	if !bytes.Equal(pk.Bytes(), pk2.Bytes()) {
		t.Fatal("round-trip public key mismatch")
	}
}