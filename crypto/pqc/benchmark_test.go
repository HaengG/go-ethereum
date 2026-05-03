// Copyright 2024 PureChain Authors
// Comprehensive benchmark suite for PQ-PureChain paper evaluation.
//
// Run:
//   go test -bench=. -benchmem -benchtime=3s -count=5 ./crypto/pqc/...
//
// Categories:
//   1. DSA KeyGen / Sign / Verify (per tier)
//   2. KEM KeyGen / Encaps / Decaps
//   3. Hybrid Sign / Verify
//   4. Epoch Key Derivation
//   5. Address Derivation
//   6. Size Comparison (reported via b.ReportMetric)

package pqc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"testing"
)

// ════════════════════════════════════════════════════════════════════════════════
// 1. DSA Benchmarks (per tier)
// ════════════════════════════════════════════════════════════════════════════════

func BenchmarkDSAKeyGen_Consensus(b *testing.B) {
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.DSAKeyGen(TierConsensus) //nolint
	}
}

func BenchmarkDSAKeyGen_Standard(b *testing.B) {
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.DSAKeyGen(TierStandard) //nolint
	}
}

func BenchmarkDSASign_Consensus(b *testing.B) {
	msg := make([]byte, 32)
	_, sec, _ := Default.DSAKeyGen(TierConsensus)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.DSASign(TierConsensus, sec, msg) //nolint
	}
}

func BenchmarkDSASign_Standard(b *testing.B) {
	msg := make([]byte, 32)
	_, sec, _ := Default.DSAKeyGen(TierStandard)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.DSASign(TierStandard, sec, msg) //nolint
	}
}

func BenchmarkDSAVerify_Consensus(b *testing.B) {
	msg := make([]byte, 32)
	pub, sec, _ := Default.DSAKeyGen(TierConsensus)
	sig, _ := Default.DSASign(TierConsensus, sec, msg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.DSAVerify(TierConsensus, pub, msg, sig)
	}
}

func BenchmarkDSAVerify_Standard(b *testing.B) {
	msg := make([]byte, 32)
	pub, sec, _ := Default.DSAKeyGen(TierStandard)
	sig, _ := Default.DSASign(TierStandard, sec, msg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.DSAVerify(TierStandard, pub, msg, sig)
	}
}

// ════════════════════════════════════════════════════════════════════════════════
// 2. KEM Benchmarks
// ════════════════════════════════════════════════════════════════════════════════

func BenchmarkKEMKeyGen(b *testing.B) {
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.KEMKeyGen() //nolint
	}
}

func BenchmarkKEMEncapsulate(b *testing.B) {
	ek, _, _ := Default.KEMKeyGen()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.KEMEncapsulate(ek) //nolint
	}
}

func BenchmarkKEMDecapsulate(b *testing.B) {
	ek, dk, _ := Default.KEMKeyGen()
	ct, _, _ := Default.KEMEncapsulate(ek)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.KEMDecapsulate(dk, ct) //nolint
	}
}

// ════════════════════════════════════════════════════════════════════════════════
// 3. Hybrid (ECDSA + ML-DSA) Benchmarks
// ════════════════════════════════════════════════════════════════════════════════

func generateECDSAKey() *ecdsa.PrivateKey {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return key
}

func ecdsaKeyToBytes(key *ecdsa.PrivateKey) []byte {
	return key.D.FillBytes(make([]byte, 32))
}

func ecdsaPubToBytes(key *ecdsa.PrivateKey) []byte {
	pub := elliptic.MarshalCompressed(key.Curve, key.PublicKey.X, key.PublicKey.Y)
	return pub
}

func BenchmarkHybridSign(b *testing.B) {
	ecKey := generateECDSAKey()
	ecBytes := ecdsaKeyToBytes(ecKey)
	_, mlKey, _ := Default.DSAKeyGen(TierStandard)
	msg := make([]byte, 32)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.HybridSign(ecBytes, TierStandard, mlKey, msg) //nolint
	}
}

func BenchmarkHybridVerify(b *testing.B) {
	ecKey := generateECDSAKey()
	ecBytes := ecdsaKeyToBytes(ecKey)
	ecPub := ecdsaPubToBytes(ecKey)
	mlPub, mlKey, _ := Default.DSAKeyGen(TierStandard)
	msg := make([]byte, 32)
	sig, _ := Default.HybridSign(ecBytes, TierStandard, mlKey, msg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Default.HybridVerify(ecPub, TierStandard, mlPub, msg, sig)
	}
}

// ════════════════════════════════════════════════════════════════════════════════
// 4. Epoch Key Derivation Benchmark
// ════════════════════════════════════════════════════════════════════════════════

func BenchmarkEpochKeyDerive(b *testing.B) {
	masterSeed := make([]byte, 32)
	rand.Read(masterSeed)
	chainID := big.NewInt(1337)
	mgr := NewEpochKeyManager(masterSeed, chainID)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mgr.KeyForBlock(uint64(i)*100, 100)
	}
}

// ════════════════════════════════════════════════════════════════════════════════
// 5. Address Derivation Benchmark
// ════════════════════════════════════════════════════════════════════════════════

func BenchmarkPubkeyToAddress_Consensus(b *testing.B) {
	pub, _, _ := Default.DSAKeyGen(TierConsensus)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		PubkeyToAddress(pub)
	}
}

func BenchmarkPubkeyToAddress_Standard(b *testing.B) {
	pub, _, _ := Default.DSAKeyGen(TierStandard)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		PubkeyToAddress(pub)
	}
}

// ════════════════════════════════════════════════════════════════════════════════
// 6. Size Metrics (reported as custom metrics for paper tables)
// ════════════════════════════════════════════════════════════════════════════════

func BenchmarkSizeMetrics_Consensus(b *testing.B) {
	prof := DSAProfiles[ProfileConsensus]
	b.ReportMetric(float64(prof.PublicKeySize), "pubkey_bytes")
	b.ReportMetric(float64(prof.SecretKeySize), "seckey_bytes")
	b.ReportMetric(float64(prof.SignatureSize), "sig_bytes")
	// Run a trivial loop so the benchmark is valid
	for i := 0; i < b.N; i++ {
	}
}

func BenchmarkSizeMetrics_Standard(b *testing.B) {
	prof := DSAProfiles[ProfileStandard]
	b.ReportMetric(float64(prof.PublicKeySize), "pubkey_bytes")
	b.ReportMetric(float64(prof.SecretKeySize), "seckey_bytes")
	b.ReportMetric(float64(prof.SignatureSize), "sig_bytes")
	for i := 0; i < b.N; i++ {
	}
}

func BenchmarkSizeMetrics_KEM(b *testing.B) {
	prof := KEMProfiles[ProfileKEMSession]
	b.ReportMetric(float64(prof.EncapsKeySize), "ek_bytes")
	b.ReportMetric(float64(prof.DecapsKeySize), "dk_bytes")
	b.ReportMetric(float64(prof.CiphertextSize), "ct_bytes")
	b.ReportMetric(float64(prof.SharedSecretSize), "ss_bytes")
	for i := 0; i < b.N; i++ {
	}
}

// ════════════════════════════════════════════════════════════════════════════════
// 7. Comparison: ECDSA vs PQC (for paper Table)
// ════════════════════════════════════════════════════════════════════════════════

func BenchmarkECDSASign_P256(b *testing.B) {
	key := generateECDSAKey()
	msg := make([]byte, 32)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ecdsa.Sign(rand.Reader, key, msg) //nolint
	}
}

func BenchmarkECDSAVerify_P256(b *testing.B) {
	key := generateECDSAKey()
	msg := make([]byte, 32)
	r, s, _ := ecdsa.Sign(rand.Reader, key, msg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ecdsa.Verify(&key.PublicKey, msg, r, s)
	}
}

// ════════════════════════════════════════════════════════════════════════════════
// 8. Transaction Size Simulation (overhead per TX)
// ════════════════════════════════════════════════════════════════════════════════

func BenchmarkTxOverhead(b *testing.B) {
	// Legacy ECDSA TX: 65B signature + 33B compressed pubkey = 98B crypto overhead
	ecdsaOverhead := 65 + 33

	// PQCTx (Consensus): sig + pubkey (first TX full mode)
	consProf := DSAProfiles[ProfileConsensus]
	pqcConsensusOverhead := consProf.SignatureSize + consProf.PublicKeySize

	// PQCTx (Standard): sig + pubkey (first TX full mode)
	stdProf := DSAProfiles[ProfileStandard]
	pqcStandardOverhead := stdProf.SignatureSize + stdProf.PublicKeySize

	// PQCTx (Standard, hash mode): sig + 32B hash
	pqcStandardHashOverhead := stdProf.SignatureSize + 32

	// HybridTx: ECDSA(65) + ML-DSA sig + ML-DSA pubkey
	hybridOverhead := 65 + stdProf.SignatureSize + stdProf.PublicKeySize

	b.ReportMetric(float64(ecdsaOverhead), "ecdsa_overhead_bytes")
	b.ReportMetric(float64(pqcConsensusOverhead), "pqc_consensus_overhead_bytes")
	b.ReportMetric(float64(pqcStandardOverhead), "pqc_standard_full_overhead_bytes")
	b.ReportMetric(float64(pqcStandardHashOverhead), "pqc_standard_hash_overhead_bytes")
	b.ReportMetric(float64(hybridOverhead), "hybrid_overhead_bytes")

	for i := 0; i < b.N; i++ {
	}
}

// ════════════════════════════════════════════════════════════════════════════════
// 9. Block Size Simulation (N transactions per block)
// ════════════════════════════════════════════════════════════════════════════════

func BenchmarkBlockSizeEstimate(b *testing.B) {
	txPerBlock := 100
	baseTxSize := 120 // typical base TX payload (to, value, gas, data) in bytes

	stdProf := DSAProfiles[ProfileStandard]

	ecdsaBlockSize := txPerBlock * (baseTxSize + 65 + 33)
	pqcBlockSizeFull := txPerBlock * (baseTxSize + stdProf.SignatureSize + stdProf.PublicKeySize)
	// Realistic: 1 full + 99 hash mode
	pqcBlockSizeRealistic := (baseTxSize + stdProf.SignatureSize + stdProf.PublicKeySize) +
		(txPerBlock-1)*(baseTxSize+stdProf.SignatureSize+32)

	b.ReportMetric(float64(ecdsaBlockSize)/1024, "ecdsa_block_KB")
	b.ReportMetric(float64(pqcBlockSizeFull)/1024, "pqc_full_block_KB")
	b.ReportMetric(float64(pqcBlockSizeRealistic)/1024, "pqc_realistic_block_KB")
	b.ReportMetric(float64(pqcBlockSizeRealistic)/float64(ecdsaBlockSize), "pqc_vs_ecdsa_ratio")

	for i := 0; i < b.N; i++ {
	}
}

// ════════════════════════════════════════════════════════════════════════════════
// 10. Full TX Lifecycle (KeyGen → Sign → Verify) — End-to-End Latency
// ════════════════════════════════════════════════════════════════════════════════

func BenchmarkFullTxLifecycle_Consensus(b *testing.B) {
	msg := make([]byte, 32)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pub, sec, _ := Default.DSAKeyGen(TierConsensus)
		sig, _ := Default.DSASign(TierConsensus, sec, msg)
		Default.DSAVerify(TierConsensus, pub, msg, sig)
	}
}

func BenchmarkFullTxLifecycle_Standard(b *testing.B) {
	msg := make([]byte, 32)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pub, sec, _ := Default.DSAKeyGen(TierStandard)
		sig, _ := Default.DSASign(TierStandard, sec, msg)
		Default.DSAVerify(TierStandard, pub, msg, sig)
	}
}

func BenchmarkFullHandshakeLifecycle(b *testing.B) {
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Initiator generates KEM keypair
		ek, dk, _ := Default.KEMKeyGen()
		// Responder encapsulates
		ct, ss1, _ := Default.KEMEncapsulate(ek)
		// Initiator decapsulates
		ss2, _ := Default.KEMDecapsulate(dk, ct)
		_ = ss1
		_ = ss2
	}
}
