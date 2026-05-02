package mldsa_test

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/crypto/pqc/mldsa/mldsa33"
	"github.com/ethereum/go-ethereum/crypto/pqc/mldsa/mldsa54"
)

// TestMldsa33Sizes verifies the concrete key and signature sizes for mldsa33.
func TestMldsa33Sizes(t *testing.T) {
	t.Logf("mldsa33: pk=%d sk=%d sig=%d",
		mldsa33.PublicKeySize, mldsa33.PrivateKeySize, mldsa33.SignatureSize)

	if mldsa33.PublicKeySize != 992 {
		t.Errorf("PublicKeySize: got %d want 992", mldsa33.PublicKeySize)
	}
	if mldsa33.SignatureSize != 1823 {
		t.Errorf("SignatureSize: got %d want 1823", mldsa33.SignatureSize)
	}
}

// TestMldsa54Sizes verifies the concrete key and signature sizes for mldsa54.
func TestMldsa54Sizes(t *testing.T) {
	t.Logf("mldsa54: pk=%d sk=%d sig=%d",
		mldsa54.PublicKeySize, mldsa54.PrivateKeySize, mldsa54.SignatureSize)

	if mldsa54.PublicKeySize != 1632 {
		t.Errorf("PublicKeySize: got %d want 1632", mldsa54.PublicKeySize)
	}
	if mldsa54.SignatureSize != 2673 {
		t.Errorf("SignatureSize: got %d want 2673", mldsa54.SignatureSize)
	}
}

// TestMldsa33SignVerify exercises key generation, signing, and verification.
func TestMldsa33SignVerify(t *testing.T) {
	pk, sk, err := mldsa33.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	msg := []byte("purechain-mldsa33-test")
	sig := make([]byte, mldsa33.SignatureSize)
	if err := mldsa33.SignTo(sk, msg, nil, false, sig); err != nil {
		t.Fatalf("SignTo: %v", err)
	}

	if !mldsa33.Verify(pk, msg, nil, sig) {
		t.Fatal("Verify failed")
	}

	// Tamper: flip one byte in the signature.
	tampered := make([]byte, len(sig))
	copy(tampered, sig)
	tampered[10] ^= 0xFF
	if mldsa33.Verify(pk, msg, nil, tampered) {
		t.Fatal("Verify should fail on tampered sig")
	}
}

// TestMldsa54SignVerify exercises key generation, signing, and verification.
func TestMldsa54SignVerify(t *testing.T) {
	pk, sk, err := mldsa54.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	msg := []byte("purechain-mldsa54-test")
	sig := make([]byte, mldsa54.SignatureSize)
	if err := mldsa54.SignTo(sk, msg, nil, false, sig); err != nil {
		t.Fatalf("SignTo: %v", err)
	}

	if !mldsa54.Verify(pk, msg, nil, sig) {
		t.Fatal("Verify failed")
	}
}

// TestMldsa33Determinism checks that two identical seeds yield equal keys and equal sigs.
func TestMldsa33Determinism(t *testing.T) {
	var seed [mldsa33.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}

	pk1, sk1 := mldsa33.NewKeyFromSeed(&seed)
	pk2, sk2 := mldsa33.NewKeyFromSeed(&seed)

	if !bytes.Equal(pk1.Bytes(), pk2.Bytes()) {
		t.Fatal("public keys from same seed differ")
	}

	msg := []byte("determinism-test")
	sig1 := make([]byte, mldsa33.SignatureSize)
	sig2 := make([]byte, mldsa33.SignatureSize)
	_ = mldsa33.SignTo(sk1, msg, nil, false, sig1)
	_ = mldsa33.SignTo(sk2, msg, nil, false, sig2)

	if !bytes.Equal(sig1, sig2) {
		t.Fatal("deterministic sigs from same key differ")
	}
}

// TestMldsa33CrossKeyReject verifies that a sig by key A does not verify under key B.
func TestMldsa33CrossKeyReject(t *testing.T) {
	pk1, sk1, _ := mldsa33.GenerateKey(nil)
	pk2, _, _ := mldsa33.GenerateKey(nil)

	msg := []byte("cross-key-test")
	sig := make([]byte, mldsa33.SignatureSize)
	_ = mldsa33.SignTo(sk1, msg, nil, false, sig)

	if mldsa33.Verify(pk2, msg, nil, sig) {
		t.Fatal("sig by key1 must not verify under key2")
	}
	_ = pk1
}

// TestMldsa33SeedRoundTrip checks Seed() and NewKeyFromSeed round-trip.
func TestMldsa33SeedRoundTrip(t *testing.T) {
	pk, sk, _ := mldsa33.GenerateKey(nil)
	seed := sk.Seed()
	if len(seed) != mldsa33.SeedSize {
		t.Fatalf("Seed length: got %d want %d", len(seed), mldsa33.SeedSize)
	}

	var s [mldsa33.SeedSize]byte
	copy(s[:], seed)
	pk2, _ := mldsa33.NewKeyFromSeed(&s)

	if !bytes.Equal(pk.Bytes(), pk2.Bytes()) {
		t.Fatal("round-trip public key mismatch")
	}
}
