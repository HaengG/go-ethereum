package pqc

import (
	"bytes"
	"math/big"
	"testing"
)

// ── DSA round-trip ────────────────────────────────────────────────────────────

func TestDSARoundTrip(t *testing.T) {
	msg := []byte("PureChain PQC test message")
	for _, tier := range []SecurityTier{TierConsensus, TierStandard} {
		pub, sec, err := Default.DSAKeyGen(tier)
		if err != nil {
			t.Fatalf("tier %d: keygen: %v", tier, err)
		}
		sig, err := Default.DSASign(tier, sec, msg)
		if err != nil {
			t.Fatalf("tier %d: sign: %v", tier, err)
		}
		if !Default.DSAVerify(tier, pub, msg, sig) {
			t.Fatalf("tier %d: verify failed", tier)
		}
		if Default.DSAVerify(tier, pub, []byte("tampered"), sig) {
			t.Fatalf("tier %d: verify should fail on tampered message", tier)
		}
	}
}

// Cross-tier signatures must not verify (different key sizes / algorithms).
func TestCrossTierRejection(t *testing.T) {
	msg := []byte("cross-tier test")
	pubC, secC, _ := Default.DSAKeyGen(TierConsensus)
	pubS, _, _ := Default.DSAKeyGen(TierStandard)

	// Sign with Consensus key, verify with Standard profile → must fail
	sig, _ := Default.DSASign(TierConsensus, secC, msg)
	if Default.DSAVerify(TierStandard, pubC, msg, sig) {
		t.Fatal("cross-tier: Consensus sig verified against Standard profile")
	}
	// pubS is wrong size for Consensus tier → must fail
	if Default.DSAVerify(TierConsensus, pubS, msg, sig) {
		t.Fatal("cross-tier: wrong pubkey passed Consensus verify")
	}
}

// ── DSAPublicFromSecret ───────────────────────────────────────────────────────

func TestDSAPublicFromSecret(t *testing.T) {
	for _, tier := range []SecurityTier{TierConsensus, TierStandard} {
		pub, sec, err := Default.DSAKeyGen(tier)
		if err != nil {
			t.Fatalf("tier %d: keygen: %v", tier, err)
		}
		got, err := Default.DSAPublicFromSecret(tier, sec)
		if err != nil {
			t.Fatalf("tier %d: PublicFromSecret: %v", tier, err)
		}
		if !bytes.Equal(pub, got) {
			t.Fatalf("tier %d: recovered public key differs", tier)
		}
	}
}

// ── ValidateFields ────────────────────────────────────────────────────────────

func TestValidateFields(t *testing.T) {
	pub, _, _ := Default.DSAKeyGen(TierStandard)
	profile := Default.ProfileFor(TierStandard)
	goodSig := make([]byte, profile.SignatureSize)

	if err := Default.ValidateFields(TierStandard, pub, goodSig); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := Default.ValidateFields(TierStandard, pub[:10], goodSig); err == nil {
		t.Fatal("expected error for short pubkey")
	}
	if err := Default.ValidateFields(TierStandard, pub, goodSig[:5]); err == nil {
		t.Fatal("expected error for short sig")
	}
}

// ── KEM round-trip ────────────────────────────────────────────────────────────

func TestKEMRoundTrip(t *testing.T) {
	ek, dk, err := Default.KEMKeyGen()
	if err != nil {
		t.Fatalf("KEMKeyGen: %v", err)
	}
	ct, ss1, err := Default.KEMEncapsulate(ek)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	ss2, err := Default.KEMDecapsulate(dk, ct)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if !bytes.Equal(ss1, ss2) {
		t.Fatal("shared secret mismatch")
	}
}

// ── Address derivation ────────────────────────────────────────────────────────

func TestAddressDerivation(t *testing.T) {
	pub, _, _ := Default.DSAKeyGen(TierStandard)
	a1 := Default.PubkeyToAddress(pub)
	a2 := Default.PubkeyToAddress(pub)
	if a1 != a2 {
		t.Fatal("address derivation is not deterministic")
	}
	pub2, _, _ := Default.DSAKeyGen(TierStandard)
	if Default.PubkeyToAddress(pub2) == a1 {
		t.Fatal("different keys produced same address")
	}
}

// ── ProfileFor / KEMProfileInfo ───────────────────────────────────────────────

func TestProfileMetadata(t *testing.T) {
	pc := Default.ProfileFor(TierConsensus)
	ps := Default.ProfileFor(TierStandard)
	kem := Default.KEMProfileInfo()

	if pc.Name != ProfileConsensus {
		t.Fatalf("unexpected consensus profile name: %q", pc.Name)
	}
	if ps.Name != ProfileStandard {
		t.Fatalf("unexpected standard profile name: %q", ps.Name)
	}
	if kem.Name != ProfileKEMSession {
		t.Fatalf("unexpected KEM profile name: %q", kem.Name)
	}
	// Consensus must be lighter than Standard
	if pc.PublicKeySize >= ps.PublicKeySize {
		t.Fatalf("Consensus pubkey (%d) should be smaller than Standard (%d)",
			pc.PublicKeySize, ps.PublicKeySize)
	}
}

// ── Custom config via NewTieredCAL ────────────────────────────────────────────

func TestCustomConfig(t *testing.T) {
	cfg := DefaultConfig()
	cal := NewTieredCAL(cfg)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig invalid: %v", err)
	}
	pub, sec, err := cal.DSAKeyGen(TierConsensus)
	if err != nil {
		t.Fatalf("custom CAL keygen: %v", err)
	}
	sig, err := cal.DSASign(TierConsensus, sec, []byte("hello"))
	if err != nil {
		t.Fatalf("custom CAL sign: %v", err)
	}
	if !cal.DSAVerify(TierConsensus, pub, []byte("hello"), sig) {
		t.Fatal("custom CAL verify failed")
	}
}

// ── Epoch key derivation ──────────────────────────────────────────────────────

func TestEpochKeyDeterminism(t *testing.T) {
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i)
	}
	chainID := big.NewInt(900520900520)

	k1, err := DeriveEpochKey(master, chainID, 5)
	if err != nil {
		t.Fatalf("DeriveEpochKey: %v", err)
	}
	k2, err := DeriveEpochKey(master, chainID, 5)
	if err != nil {
		t.Fatalf("DeriveEpochKey: %v", err)
	}
	if !bytes.Equal(k1.PublicKey, k2.PublicKey) {
		t.Fatal("epoch key derivation is not deterministic")
	}
}

func TestEpochKeyIsolation(t *testing.T) {
	master := make([]byte, 32)
	chainID := big.NewInt(900520900520)

	k1, _ := DeriveEpochKey(master, chainID, 1)
	k2, _ := DeriveEpochKey(master, chainID, 2)
	if bytes.Equal(k1.PublicKey, k2.PublicKey) {
		t.Fatal("different epochs produced the same key")
	}
	// Epoch 1 key cannot verify Epoch 2 signature
	msg := []byte("epoch isolation test")
	sig2, _ := DSASign(ProfileConsensus, k2.SecretKey, msg)
	if DSAVerify(ProfileConsensus, k1.PublicKey, msg, sig2) {
		t.Fatal("epoch isolation violated: wrong epoch key verified signature")
	}
}

func TestEpochKeyManagerRotation(t *testing.T) {
	master := make([]byte, 32)
	mgr := NewEpochKeyManager(master, big.NewInt(900520900520))
	epochLen := uint64(30000)

	key0, err := mgr.KeyForBlock(0, epochLen)
	if err != nil {
		t.Fatalf("KeyForBlock(0): %v", err)
	}
	// Same epoch → same key
	key0b, _ := mgr.KeyForBlock(epochLen-1, epochLen)
	if !bytes.Equal(key0.PublicKey, key0b.PublicKey) {
		t.Fatal("same epoch should return same key")
	}
	// Next epoch → different key
	key1, _ := mgr.KeyForBlock(epochLen, epochLen)
	if bytes.Equal(key0.PublicKey, key1.PublicKey) {
		t.Fatal("new epoch should produce new key")
	}
}

// ── Config.Phase ──────────────────────────────────────────────────────────────

func TestConfigPhase(t *testing.T) {
	cfg := &Config{
		HybridForkBlock:      big.NewInt(100),
		MandatoryHybridBlock: big.NewInt(200),
		PQCOnlyForkBlock:     big.NewInt(300),
	}
	cases := []struct{ block, want int64 }{
		{50, 0}, {100, 1}, {150, 1}, {200, 2}, {250, 2}, {300, 3},
	}
	for _, tc := range cases {
		got := cfg.Phase(big.NewInt(tc.block))
		if got != int(tc.want) {
			t.Fatalf("block %d: phase got %d want %d", tc.block, got, tc.want)
		}
	}
}

// ── Benchmarks ───────────────────────────────────────────────────────────────

func BenchmarkDSASignConsensus(b *testing.B) {
	msg := make([]byte, 32)
	_, sec, _ := Default.DSAKeyGen(TierConsensus)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.DSASign(TierConsensus, sec, msg) //nolint
	}
}

func BenchmarkDSAVerifyConsensus(b *testing.B) {
	msg := make([]byte, 32)
	pub, sec, _ := Default.DSAKeyGen(TierConsensus)
	sig, _ := Default.DSASign(TierConsensus, sec, msg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.DSAVerify(TierConsensus, pub, msg, sig)
	}
}

func BenchmarkDSASignStandard(b *testing.B) {
	msg := make([]byte, 32)
	_, sec, _ := Default.DSAKeyGen(TierStandard)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.DSASign(TierStandard, sec, msg) //nolint
	}
}

func BenchmarkDSAVerifyStandard(b *testing.B) {
	msg := make([]byte, 32)
	pub, sec, _ := Default.DSAKeyGen(TierStandard)
	sig, _ := Default.DSASign(TierStandard, sec, msg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.DSAVerify(TierStandard, pub, msg, sig)
	}
}
