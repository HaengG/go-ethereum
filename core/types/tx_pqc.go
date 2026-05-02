package types

import (
	"bytes"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
)

// PubKeyMode controls how the public key is embedded in a PQCTx.
const (
	PubKeyModeFull  uint8 = 0 // full ML-DSA public key — used on first TX from account
	PubKeyModeHash  uint8 = 1 // Keccak-256(pubKey) — subsequent TXs (~98% savings)
)

// PQCTx is a PureChain post-quantum transaction (type 0x05).
// Uses ML-DSA (PC-DSA-Standard tier) for signing. Unlike ECDSA, ML-DSA
// cannot recover the public key from a signature, so pubKey must be
// explicitly included or referenced via a 32-byte hash.
type PQCTx struct {
	ChainID    *big.Int
	Nonce      uint64
	GasTipCap  *big.Int // maxPriorityFeePerGas
	GasFeeCap  *big.Int // maxFeePerGas
	Gas        uint64
	To         *common.Address `rlp:"nil"`
	Value      *big.Int
	Data       []byte
	AccessList AccessList

	// PQC signature fields (excluded from sign hash).
	DSAProfile string // e.g. "PC-DSA-Standard"
	PubKeyMode uint8  // 0=full, 1=hash reference
	PublicKey  []byte // full ML-DSA pubkey or 32-byte hash
	Signature  []byte // ML-DSA signature
}

// copy creates a deep copy.
func (tx *PQCTx) copy() TxData {
	cpy := &PQCTx{
		Nonce:      tx.Nonce,
		To:         copyAddressPtr(tx.To),
		Data:       common.CopyBytes(tx.Data),
		Gas:        tx.Gas,
		AccessList: make(AccessList, len(tx.AccessList)),
		Value:      new(big.Int),
		ChainID:    new(big.Int),
		GasTipCap:  new(big.Int),
		GasFeeCap:  new(big.Int),
		DSAProfile: tx.DSAProfile,
		PubKeyMode: tx.PubKeyMode,
		PublicKey:  common.CopyBytes(tx.PublicKey),
		Signature:  common.CopyBytes(tx.Signature),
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
	return cpy
}

// TxData interface implementation.
func (tx *PQCTx) txType() byte           { return PQCTxType }
func (tx *PQCTx) chainID() *big.Int      { return tx.ChainID }
func (tx *PQCTx) accessList() AccessList { return tx.AccessList }
func (tx *PQCTx) data() []byte           { return tx.Data }
func (tx *PQCTx) gas() uint64            { return tx.Gas }
func (tx *PQCTx) gasFeeCap() *big.Int    { return tx.GasFeeCap }
func (tx *PQCTx) gasTipCap() *big.Int    { return tx.GasTipCap }
func (tx *PQCTx) gasPrice() *big.Int     { return tx.GasFeeCap }
func (tx *PQCTx) value() *big.Int        { return tx.Value }
func (tx *PQCTx) nonce() uint64          { return tx.Nonce }
func (tx *PQCTx) to() *common.Address    { return tx.To }

// rawSignatureValues returns nil for PQCTx — no ECDSA v/r/s.
func (tx *PQCTx) rawSignatureValues() (v, r, s *big.Int) {
	return nil, nil, nil
}

// setSignatureValues is a no-op for PQCTx (ECDSA fields not used).
func (tx *PQCTx) setSignatureValues(chainID, v, r, s *big.Int) {}

func (tx *PQCTx) effectiveGasPrice(dst *big.Int, baseFee *big.Int) *big.Int {
	if baseFee == nil {
		return dst.Set(tx.GasFeeCap)
	}
	tip := dst.Sub(tx.GasFeeCap, baseFee)
	if tip.Cmp(tx.GasTipCap) > 0 {
		tip.Set(tx.GasTipCap)
	}
	return tip.Add(tip, baseFee)
}

// sigHash returns the hash signed by ML-DSA. PublicKey and Signature are
// excluded so that the signed content does not depend on the signature itself.
func (tx *PQCTx) sigHash(chainID *big.Int) common.Hash {
	return prefixedRlpHash(PQCTxType, []interface{}{
		chainID,
		tx.Nonce, tx.GasTipCap, tx.GasFeeCap,
		tx.Gas, tx.To, tx.Value, tx.Data,
		tx.AccessList,
		tx.DSAProfile, tx.PubKeyMode,
		// PublicKey and Signature intentionally excluded
	})
}

// encode writes the typed transaction encoding: type-byte || RLP(fields).
func (tx *PQCTx) encode(b *bytes.Buffer) error {
	return rlp.Encode(b, tx)
}

// decode parses the RLP body (without the type byte).
func (tx *PQCTx) decode(input []byte) error {
	return rlp.DecodeBytes(input, tx)
}
