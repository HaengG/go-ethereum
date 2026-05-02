package params

import "math/big"

// PQC migration phases.
const (
	// PQCPhase0 is the pre-fork phase: only legacy ECDSA transactions are
	// accepted; PQCTx and HybridTx are not yet valid.
	PQCPhase0 = 0

	// PQCPhase1 starts at HybridForkBlock: ECDSA, HybridTx, and PQCTx are all
	// accepted (opt-in hybrid period; wallets can upgrade at their own pace).
	PQCPhase1 = 1

	// PQCPhase2 starts at MandatoryHybridBlock: legacy ECDSA-only transactions
	// are rejected; HybridTx (dual-signed) and PQCTx are required.
	PQCPhase2 = 2

	// PQCPhase3 starts at PQCOnlyForkBlock: only PQCTx (pure ML-DSA) are
	// accepted; HybridTx are also rejected as the ECDSA component is removed.
	PQCPhase3 = 3
)

// PQCPhase returns the active PQC migration phase for the given block number.
// Returns PQCPhase0 when cfg is nil (PQC not configured for this chain).
//
// Fork schedule:
//
//	Block < HybridForkBlock       → Phase 0 (ECDSA only)
//	HybridForkBlock ≤ block       → Phase 1 (ECDSA + HybridTx + PQCTx)
//	MandatoryHybridBlock ≤ block  → Phase 2 (HybridTx + PQCTx only)
//	PQCOnlyForkBlock ≤ block      → Phase 3 (PQCTx only)
func PQCPhase(cfg *PQCConfig, blockNum *big.Int) int {
	if cfg == nil || blockNum == nil {
		return PQCPhase0
	}
	if cfg.PQCOnlyForkBlock != nil && blockNum.Cmp(cfg.PQCOnlyForkBlock) >= 0 {
		return PQCPhase3
	}
	if cfg.MandatoryHybridBlock != nil && blockNum.Cmp(cfg.MandatoryHybridBlock) >= 0 {
		return PQCPhase2
	}
	if cfg.HybridForkBlock != nil && blockNum.Cmp(cfg.HybridForkBlock) >= 0 {
		return PQCPhase1
	}
	return PQCPhase0
}

// IsTxTypeAllowed reports whether the given EIP-2718 transaction type is
// permitted in the current PQC migration phase.
//
//	Phase 0: legacy types (0x00–0x04) only
//	Phase 1: all types (opt-in; ECDSA, HybridTx 0x06, PQCTx 0x05)
//	Phase 2: HybridTx (0x06) and PQCTx (0x05) only
//	Phase 3: PQCTx (0x05) only
func IsTxTypeAllowed(phase int, txType byte) bool {
	const pqcTxType    byte = 0x05
	const hybridTxType byte = 0x06

	switch phase {
	case PQCPhase0:
		return txType != pqcTxType && txType != hybridTxType
	case PQCPhase1:
		return true
	case PQCPhase2:
		return txType == pqcTxType || txType == hybridTxType
	case PQCPhase3:
		return txType == pqcTxType
	default:
		return false
	}
}

// DefaultPQCConfig returns a PQCConfig with sensible defaults.
// Fork blocks are not set (nil); callers must configure them for their chain.
func DefaultPQCConfig() *PQCConfig {
	return &PQCConfig{
		ConsensusDSAProfile: "PC-DSA-Consensus",
		TxDSAProfile:        "PC-DSA-Standard",
		KEMProfile:          "PC-KEM-Session",
		EpochLength:         30000,
	}
}
