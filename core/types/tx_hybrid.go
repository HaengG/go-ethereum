package types

import (
	"bytes"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
)

// HybridTx is a PureChain hybrid transaction (type 0x06).
// Carries both an ECDSA signature (for backward compatibility / address recovery)
// and an ML-DSA signature (for quantum resistance). Used during the migration
// period (Phase 1 → Phase 2 of the hybrid fork).
type HybridTx struct {
	ChainID    *big.Int
	Nonce      uint64
	GasTipCap  *big.Int
	GasFeeCap  *big.Int
	Gas        uint64
	To         *common.Address `rlp:"nil"`
	Value      *big.Int
	Data       []byte
	AccessList AccessList

	// ECDSA signature (existing infrastructure, address recovery via ecrecover).
	V *big.Int
	R *big.Int
	S *big.Int

	// ML-DSA signature (quantum-resistant additional authentication).
	DSAProfile string // e.g. "PC-DSA-Standard"
	PublicKey  []byte // full ML-DSA public key
	PQCSig     []byte // ML-DSA signature
}

// copy creates a deep copy.
func (tx *HybridTx) copy() TxData {
	cpy := &HybridTx{
		Nonce:      tx.Nonce,
		To:         copyAddressPtr(tx.To),
		Data:       common.CopyBytes(tx.Data),
		Gas:        tx.Gas,
		AccessList: make(AccessList, len(tx.AccessList)),
		Value:      new(big.Int),
		ChainID:    new(big.Int),
		GasTipCap:  new(big.Int),
		GasFeeCap:  new(big.Int),
		V:          new(big.Int),
		R:          new(big.Int),
		S:          new(big.Int),
		DSAProfile: tx.DSAProfile,
		PublicKey:  common.CopyBytes(tx.PublicKey),
		PQCSig:     common.CopyBytes(tx.PQCSig),
	}
	copy(cpy.AccessList, tx.AccessList)
	if tx.Value != nil {
		cpy.Value.Set(tx.Value)
	}
	if tx.ChainID != nil {
		cpy.ChainID.Set(tx.ChainID)
	}
	if tx.GasTipCap != nil {
		cpy.GasTipCap.Set(tx.GasTipCap)
	}
	if tx.GasFeeCap != nil {
		cpy.GasFeeCap.Set(tx.GasFeeCap)
	}
	if tx.V != nil {
		cpy.V.Set(tx.V)
	}
	if tx.R != nil {
		cpy.R.Set(tx.R)
	}
	if tx.S != nil {
		cpy.S.Set(tx.S)
	}
	return cpy
}

// TxData interface implementation.
func (tx *HybridTx) txType() byte           { return HybridTxType }
func (tx *HybridTx) chainID() *big.Int      { return tx.ChainID }
func (tx *HybridTx) accessList() AccessList { return tx.AccessList }
func (tx *HybridTx) data() []byte           { return tx.Data }
func (tx *HybridTx) gas() uint64            { return tx.Gas }
func (tx *HybridTx) gasFeeCap() *big.Int    { return tx.GasFeeCap }
func (tx *HybridTx) gasTipCap() *big.Int    { return tx.GasTipCap }
func (tx *HybridTx) gasPrice() *big.Int     { return tx.GasFeeCap }
func (tx *HybridTx) value() *big.Int        { return tx.Value }
func (tx *HybridTx) nonce() uint64          { return tx.Nonce }
func (tx *HybridTx) to() *common.Address    { return tx.To }

func (tx *HybridTx) rawSignatureValues() (v, r, s *big.Int) {
	return tx.V, tx.R, tx.S
}

func (tx *HybridTx) setSignatureValues(chainID, v, r, s *big.Int) {
	tx.ChainID, tx.V, tx.R, tx.S = chainID, v, r, s
}

func (tx *HybridTx) effectiveGasPrice(dst *big.Int, baseFee *big.Int) *big.Int {
	if baseFee == nil {
		return dst.Set(tx.GasFeeCap)
	}
	tip := dst.Sub(tx.GasFeeCap, baseFee)
	if tip.Cmp(tx.GasTipCap) > 0 {
		tip.Set(tx.GasTipCap)
	}
	return tip.Add(tip, baseFee)
}

// sigHash returns the hash for both ECDSA and ML-DSA signing.
// V, R, S, PublicKey, PQCSig are excluded from the signed content.
func (tx *HybridTx) sigHash(chainID *big.Int) common.Hash {
	return prefixedRlpHash(HybridTxType, []interface{}{
		chainID,
		tx.Nonce, tx.GasTipCap, tx.GasFeeCap,
		tx.Gas, tx.To, tx.Value, tx.Data,
		tx.AccessList,
		tx.DSAProfile,
		// V, R, S, PublicKey, PQCSig excluded
	})
}

func (tx *HybridTx) encode(b *bytes.Buffer) error {
	return rlp.Encode(b, tx)
}

func (tx *HybridTx) decode(input []byte) error {
	return rlp.DecodeBytes(input, tx)
}
