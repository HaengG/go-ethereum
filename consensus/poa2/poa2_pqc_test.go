package poa2

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	pqc "github.com/ethereum/go-ethereum/crypto/pqc"
	"github.com/ethereum/go-ethereum/params"
)

// ── helpers ────────────────────────────────────────────────────────────────

// newPQCEngine creates a PoA2 engine authorised with a fresh ML-DSA key.
// Returns the engine plus the validator address derived from the key.
func newPQCEngine(t *testing.T) (*PoA2, common.Address) {
	t.Helper()
	cfg := &params.PoA2Config{Period: 1, Epoch: 30000, InactivityThreshold: 10}
	eng := New(cfg, nil)

	_, secKey, err := pqc.Default.DSAKeyGen(pqc.TierConsensus)
	if err != nil {
		t.Fatalf("DSAKeyGen: %v", err)
	}
	if err := eng.AuthorizeMLDSA(secKey, nil); err != nil {
		t.Fatalf("AuthorizeMLDSA: %v", err)
	}
	eng.lock.RLock()
	addr := eng.pqcSigner
	eng.lock.RUnlock()
	return eng, addr
}

// minimalHeader builds the smallest valid header for seal/verify tests.
func minimalHeader(number uint64, extra []byte) *types.Header {
	return &types.Header{
		Number:     big.NewInt(int64(number)),
		Difficulty: diffInTurn,
		Extra:      extra,
		GasLimit:   8_000_000,
	}
}

// newPQCSnapshot creates a snapshot that lists addr as an active validator.
func newPQCSnapshot(addr common.Address) *Snapshot {
	snap := &Snapshot{
		config:           &params.PoA2Config{Epoch: 30000, InactivityThreshold: 10},
		Number:           0,
		Signers:          map[common.Address]struct{}{addr: {}},
		Recents:          make(map[uint64]common.Address),
		Roles:            map[common.Address]ValidatorRole{addr: RoleActive},
		Standbys:         make(map[common.Address]struct{}),
		LastActive:       map[common.Address]uint64{addr: 0},
		InactiveCount:    map[common.Address]uint64{addr: 0},
		Tally:            make(map[common.Address]Tally),
		TransitionTally:  make(map[common.Address]TransTally),
		ValidatorPubKeys: make(map[common.Address][]byte),
	}
	return snap
}

// ── extra-data encode/decode ───────────────────────────────────────────────

func TestPQCExtraEncodeNonEpoch(t *testing.T) {
	vanity := make([]byte, extraVanity)
	extra := EncodeNonEpochExtraPQC(vanity)

	if len(extra) != extraVanity+pqcConsensusSealSize {
		t.Fatalf("wrong length: got %d want %d", len(extra), extraVanity+pqcConsensusSealSize)
	}
	if !isPQCSeal(extra) {
		t.Fatal("isPQCSeal should be true for PQC non-epoch extra")
	}
	if detectSealSize(extra) != pqcConsensusSealSize {
		t.Fatal("detectSealSize mismatch")
	}
}

func TestPQCExtraEncodeEpoch(t *testing.T) {
	vanity := make([]byte, extraVanity)
	entries := []ValidatorEntry{
		{Address: common.HexToAddress("0xaaaa"), Role: RoleActive},
		{Address: common.HexToAddress("0xbbbb"), Role: RoleStandby},
	}
	extra := EncodeEpochExtraPQC(vanity, entries)
	want := extraVanity + len(entries)*validatorEntrySize + pqcConsensusSealSize
	if len(extra) != want {
		t.Fatalf("wrong length: got %d want %d", len(extra), want)
	}
	if !isPQCSeal(extra) {
		t.Fatal("isPQCSeal should be true for PQC epoch extra")
	}
	decoded, err := DecodeEpochExtra(extra)
	if err != nil {
		t.Fatalf("DecodeEpochExtra: %v", err)
	}
	if len(decoded) != len(entries) {
		t.Fatalf("decoded entry count: got %d want %d", len(decoded), len(entries))
	}
}

func TestECDSAExtraNotPQC(t *testing.T) {
	vanity := make([]byte, extraVanity)
	extra := EncodeNonEpochExtra(vanity)
	if isPQCSeal(extra) {
		t.Fatal("isPQCSeal should be false for ECDSA extra")
	}
	if detectSealSize(extra) != extraSeal {
		t.Fatal("detectSealSize should return extraSeal for ECDSA extra")
	}
}

func TestSealExtractRoundTrip(t *testing.T) {
	vanity := make([]byte, extraVanity)
	extra := EncodeNonEpochExtraPQC(vanity)

	pubKey := make([]byte, pqcConsensusPubKeySize)
	sig := make([]byte, pqcConsensusSigSize)
	// Fill with recognisable patterns.
	for i := range pubKey {
		pubKey[i] = byte(i & 0xFF)
	}
	for i := range sig {
		sig[i] = byte((i + 1) & 0xFF)
	}

	sealed, err := SealIntoPQCExtra(extra, pubKey, sig)
	if err != nil {
		t.Fatalf("SealIntoPQCExtra: %v", err)
	}

	gotPub, gotSig, err := ExtractPQCSeal(sealed)
	if err != nil {
		t.Fatalf("ExtractPQCSeal: %v", err)
	}
	for i, b := range gotPub {
		if b != pubKey[i] {
			t.Fatalf("pubKey mismatch at byte %d: got %d want %d", i, b, pubKey[i])
		}
	}
	for i, b := range gotSig {
		if b != sig[i] {
			t.Fatalf("sig mismatch at byte %d: got %d want %d", i, b, sig[i])
		}
	}
}

// ── PQCSealHash ────────────────────────────────────────────────────────────

func TestPQCSealHashExcludesSeal(t *testing.T) {
	vanity := make([]byte, extraVanity)
	header := minimalHeader(1, EncodeNonEpochExtraPQC(vanity))

	h1 := PQCSealHash(header)

	// Modify the seal bytes — hash must stay the same.
	modExtra := make([]byte, len(header.Extra))
	copy(modExtra, header.Extra)
	modExtra[len(modExtra)-1] ^= 0xFF
	header2 := minimalHeader(1, modExtra)
	h2 := PQCSealHash(header2)

	if h1 != h2 {
		t.Fatal("PQCSealHash changed when seal bytes were flipped")
	}

	// Modify a field OUTSIDE the seal — hash must change.
	header3 := minimalHeader(2, EncodeNonEpochExtraPQC(vanity)) // different number
	h3 := PQCSealHash(header3)
	if h1 == h3 {
		t.Fatal("PQCSealHash did not change when block number changed")
	}
}

// ── AuthorizeMLDSA ─────────────────────────────────────────────────────────

func TestAuthorizeMLDSA(t *testing.T) {
	_, secKey, err := pqc.Default.DSAKeyGen(pqc.TierConsensus)
	if err != nil {
		t.Fatalf("DSAKeyGen: %v", err)
	}
	cfg := &params.PoA2Config{Period: 1, Epoch: 30000}
	eng := New(cfg, nil)

	if eng.isPQCMode() {
		t.Fatal("should not be in PQC mode before AuthorizeMLDSA")
	}
	if err := eng.AuthorizeMLDSA(secKey, nil); err != nil {
		t.Fatalf("AuthorizeMLDSA: %v", err)
	}
	if !eng.isPQCMode() {
		t.Fatal("should be in PQC mode after AuthorizeMLDSA")
	}
	if eng.pqcSigner == (common.Address{}) {
		t.Fatal("pqcSigner should not be zero after AuthorizeMLDSA")
	}
}

// ── verifyPQCSeal ─────────────────────────────────────────────────────────

func TestVerifyPQCSealValid(t *testing.T) {
	eng, addr := newPQCEngine(t)
	snap := newPQCSnapshot(addr)

	vanity := make([]byte, extraVanity)
	header := minimalHeader(1, EncodeNonEpochExtraPQC(vanity))

	// Sign via the engine's PQC key.
	sealHash := PQCSealHash(header)
	eng.lock.RLock()
	secKey := eng.pqcSecKey
	pubKey := eng.pqcPubKey
	eng.lock.RUnlock()

	sig, err := pqc.Default.DSASign(pqc.TierConsensus, secKey, sealHash.Bytes())
	if err != nil {
		t.Fatalf("DSASign: %v", err)
	}
	sealed, err := SealIntoPQCExtra(header.Extra, pubKey, sig)
	if err != nil {
		t.Fatalf("SealIntoPQCExtra: %v", err)
	}
	header.Extra = sealed

	if err := eng.verifyPQCSeal(snap, header); err != nil {
		t.Fatalf("verifyPQCSeal: %v", err)
	}
}

func TestVerifyPQCSealTamperedSig(t *testing.T) {
	eng, addr := newPQCEngine(t)
	snap := newPQCSnapshot(addr)

	vanity := make([]byte, extraVanity)
	header := minimalHeader(1, EncodeNonEpochExtraPQC(vanity))

	sealHash := PQCSealHash(header)
	eng.lock.RLock()
	secKey := eng.pqcSecKey
	pubKey := eng.pqcPubKey
	eng.lock.RUnlock()

	sig, _ := pqc.Default.DSASign(pqc.TierConsensus, secKey, sealHash.Bytes())
	sig[0] ^= 0xFF // corrupt one byte

	sealed, _ := SealIntoPQCExtra(header.Extra, pubKey, sig)
	header.Extra = sealed

	err := eng.verifyPQCSeal(snap, header)
	if err == nil {
		t.Fatal("expected errInvalidPQCSeal for tampered signature")
	}
}

func TestVerifyPQCSealUnauthorizedSigner(t *testing.T) {
	eng, _ := newPQCEngine(t)

	// Snap has a DIFFERENT validator — signer is not authorized.
	otherAddr := common.HexToAddress("0xdeadbeef")
	snap := newPQCSnapshot(otherAddr)

	vanity := make([]byte, extraVanity)
	header := minimalHeader(1, EncodeNonEpochExtraPQC(vanity))

	sealHash := PQCSealHash(header)
	eng.lock.RLock()
	secKey := eng.pqcSecKey
	pubKey := eng.pqcPubKey
	eng.lock.RUnlock()

	sig, _ := pqc.Default.DSASign(pqc.TierConsensus, secKey, sealHash.Bytes())
	sealed, _ := SealIntoPQCExtra(header.Extra, pubKey, sig)
	header.Extra = sealed

	err := eng.verifyPQCSeal(snap, header)
	if err == nil {
		t.Fatal("expected error for unauthorized signer")
	}
}

// ── Author() with PQC block ────────────────────────────────────────────────

func TestAuthorPQCBlock(t *testing.T) {
	eng, addr := newPQCEngine(t)

	vanity := make([]byte, extraVanity)
	header := minimalHeader(1, EncodeNonEpochExtraPQC(vanity))

	sealHash := PQCSealHash(header)
	eng.lock.RLock()
	secKey := eng.pqcSecKey
	pubKey := eng.pqcPubKey
	eng.lock.RUnlock()

	sig, _ := pqc.Default.DSASign(pqc.TierConsensus, secKey, sealHash.Bytes())
	sealed, _ := SealIntoPQCExtra(header.Extra, pubKey, sig)
	header.Extra = sealed

	got, err := eng.Author(header)
	if err != nil {
		t.Fatalf("Author: %v", err)
	}
	if got != addr {
		t.Fatalf("Author: got %s want %s", got.Hex(), addr.Hex())
	}
}

// ── Two-key isolation ─────────────────────────────────────────────────────

func TestPQCDifferentKeys(t *testing.T) {
	// Key A signs → Key B verifies → must fail
	engA, _ := newPQCEngine(t)
	engB, addrB := newPQCEngine(t)
	snap := newPQCSnapshot(addrB)

	vanity := make([]byte, extraVanity)
	header := minimalHeader(1, EncodeNonEpochExtraPQC(vanity))
	sealHash := PQCSealHash(header)

	// Sign with key A
	engA.lock.RLock()
	secKeyA := engA.pqcSecKey
	pubKeyA := engA.pqcPubKey
	engA.lock.RUnlock()

	sig, _ := pqc.Default.DSASign(pqc.TierConsensus, secKeyA, sealHash.Bytes())
	sealed, _ := SealIntoPQCExtra(header.Extra, pubKeyA, sig)
	header.Extra = sealed

	// Verify: address derived from pubKeyA != addrB → unauthorized
	err := engB.verifyPQCSeal(snap, header)
	if err == nil {
		t.Fatal("expected error: signer A is not in snap (only B is)")
	}
}

func TestVerifySealRejectsClassicalInPhase2(t *testing.T) {
	eng, _ := newPQCEngine(t)
	ecKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ecAddr := crypto.PubkeyToAddress(ecKey.PublicKey)
	snap := newPQCSnapshot(ecAddr)

	extra := make([]byte, extraVanity+extraSeal)
	header := minimalHeader(10, extra)
	sig, err := crypto.Sign(SealHash(header).Bytes(), ecKey)
	if err != nil {
		t.Fatalf("crypto.Sign: %v", err)
	}
	copy(header.Extra[extraVanity:], sig)

	// Phase 1 (MandatoryHybridBlock=20 > 10): classical seal permitted
	cfgP1 := &params.ChainConfig{PQC: &params.PQCConfig{
		HybridForkBlock:      big.NewInt(1),
		MandatoryHybridBlock: big.NewInt(20),
	}}
	if err := eng.verifySeal(cfgP1, snap, header); err != nil {
		t.Fatalf("Phase 1 should allow classical seal, got %v", err)
	}

	// Phase 2 (MandatoryHybridBlock=10 <= 10): classical seal MUST be rejected
	cfgP2 := &params.ChainConfig{PQC: &params.PQCConfig{
		HybridForkBlock:      big.NewInt(1),
		MandatoryHybridBlock: big.NewInt(10),
	}}
	if err := eng.verifySeal(cfgP2, snap, header); !errors.Is(err, errClassicalSealForbidden) {
		t.Fatalf("Phase 2 should reject classical seal with errClassicalSealForbidden, got %v", err)
	}
}
