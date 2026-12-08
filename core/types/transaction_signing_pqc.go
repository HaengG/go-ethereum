package types

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqc"
)

var (
	ErrInvalidPQCSignature = errors.New("invalid PQC signature")
	ErrInvalidPQCPublicKey = errors.New("invalid PQC public key")
	ErrPQCChainIDMismatch  = errors.New("PQC transaction chain ID mismatch")
	ErrNotPQCTx            = errors.New("transaction is not a PQC type")
	ErrNotHybridTx         = errors.New("transaction is not a Hybrid type")
	ErrHybridECDSAFail     = errors.New("hybrid transaction ECDSA verification failed")
	ErrHybridMLDSAFail     = errors.New("hybrid transaction ML-DSA verification failed")
)

// ── PQCSigner ─────────────────────────────────────────────────────────────────

// PQCSigner verifies and signs PQCTx (type 0x05) transactions.
// ML-DSA has no public-key recovery; the sender address is derived from the
// explicitly included public key after signature verification.
type PQCSigner struct {
	chainID *big.Int
	cal     pqc.TieredCAL
}

// NewPQCSigner creates a signer for the given chain ID.
// Pass nil for cal to use pqc.Default.
func NewPQCSigner(chainID *big.Int, cal pqc.TieredCAL) PQCSigner {
	if cal == nil {
		cal = pqc.Default
	}
	return PQCSigner{chainID: new(big.Int).Set(chainID), cal: cal}
}

func (s PQCSigner) ChainID() *big.Int { return s.chainID }

func (s PQCSigner) Equal(s2 Signer) bool {
	other, ok := s2.(PQCSigner)
	return ok && s.chainID.Cmp(other.chainID) == 0
}

// Hash returns the sign hash for a PQCTx (Signature excluded).
func (s PQCSigner) Hash(tx *Transaction) common.Hash {
	inner, ok := tx.inner.(*PQCTx)
	if !ok {
		return common.Hash{}
	}
	return inner.sigHash(s.chainID)
}

// Sender verifies the ML-DSA signature and derives the sender address.
func (s PQCSigner) Sender(tx *Transaction) (common.Address, error) {
	inner, ok := tx.inner.(*PQCTx)
	if !ok {
		return common.Address{}, ErrNotPQCTx
	}
	if inner.ChainID.Cmp(s.chainID) != 0 {
		return common.Address{}, ErrPQCChainIDMismatch
	}
	if inner.PubKeyMode != PubKeyModeFull {
		return common.Address{}, ErrInvalidPQCPublicKey
	}
	return s.SenderWithPublicKey(tx, inner.PublicKey)
}

// SenderWithPublicKey verifies a PQCTx using a full key resolved from consensus
// state for hash mode. It returns the native PQC address; the stateful caller
// resolves migrated addresses through the registry.
func (s PQCSigner) SenderWithPublicKey(tx *Transaction, pub []byte) (common.Address, error) {
	inner, ok := tx.inner.(*PQCTx)
	if !ok {
		return common.Address{}, ErrNotPQCTx
	}
	if inner.ChainID.Cmp(s.chainID) != 0 {
		return common.Address{}, ErrPQCChainIDMismatch
	}
	switch inner.PubKeyMode {
	case PubKeyModeFull:
		if !bytes.Equal(inner.PublicKey, pub) {
			return common.Address{}, ErrInvalidPQCPublicKey
		}
	case PubKeyModeHash:
		if len(inner.PublicKey) != common.HashLength || crypto.Keccak256Hash(pub) != common.BytesToHash(inner.PublicKey) {
			return common.Address{}, ErrInvalidPQCPublicKey
		}
	default:
		return common.Address{}, ErrInvalidPQCPublicKey
	}
	if inner.DSAProfile != s.cal.ProfileFor(pqc.TierStandard).Name {
		return common.Address{}, ErrInvalidPQCPublicKey
	}
	if err := s.cal.ValidateFields(pqc.TierStandard, pub, inner.Signature); err != nil {
		return common.Address{}, fmt.Errorf("%w: %v", ErrInvalidPQCPublicKey, err)
	}
	txHash := s.Hash(tx)
	if !s.cal.DSAVerify(pqc.TierStandard, pub, txHash.Bytes(), inner.Signature) {
		return common.Address{}, ErrInvalidPQCSignature
	}
	return s.cal.PubkeyToAddress(pub), nil
}

// SignatureValues returns zeros — PQCTx has no ECDSA v/r/s.
func (s PQCSigner) SignatureValues(tx *Transaction, sig []byte) (r, sv, v *big.Int, err error) {
	return new(big.Int), new(big.Int), new(big.Int), nil
}

// SignPQCTx signs a PQCTx with the given ML-DSA secret key.
func SignPQCTx(tx *Transaction, s PQCSigner, secKey []byte) (*Transaction, error) {
	inner, ok := tx.inner.(*PQCTx)
	if !ok {
		return nil, ErrNotPQCTx
	}
	pub, err := s.cal.DSAPublicFromSecret(pqc.TierStandard, secKey)
	if err != nil {
		return nil, err
	}
	cpy := inner.copy().(*PQCTx)
	switch cpy.PubKeyMode {
	case PubKeyModeFull:
		cpy.PublicKey = pub
	case PubKeyModeHash:
		pkHash := crypto.Keccak256Hash(pub)
		if len(cpy.PublicKey) != common.HashLength || common.BytesToHash(cpy.PublicKey) != pkHash {
			return nil, ErrInvalidPQCPublicKey
		}
	default:
		return nil, ErrInvalidPQCPublicKey
	}
	txHash := s.Hash(NewTx(cpy))

	sig, err := s.cal.DSASign(pqc.TierStandard, secKey, txHash.Bytes())
	if err != nil {
		return nil, fmt.Errorf("pqc: sign tx: %w", err)
	}
	// Self-verify before returning (fault injection defense).
	if !s.cal.DSAVerify(pqc.TierStandard, pub, txHash.Bytes(), sig) {
		return nil, errors.New("pqc: self-verification failed after signing")
	}

	cpy.Signature = sig
	return NewTx(cpy), nil
}

// ── HybridSigner ──────────────────────────────────────────────────────────────

// HybridSigner verifies HybridTx (type 0x06) transactions.
// Both ECDSA and ML-DSA must be valid (AND security model).
// Sender address is the ECDSA-recovered address.
type HybridSigner struct {
	chainID *big.Int
	cal     pqc.TieredCAL
}

// NewHybridSigner creates a signer for the given chain ID.
func NewHybridSigner(chainID *big.Int, cal pqc.TieredCAL) HybridSigner {
	if cal == nil {
		cal = pqc.Default
	}
	return HybridSigner{chainID: new(big.Int).Set(chainID), cal: cal}
}

func (s HybridSigner) ChainID() *big.Int { return s.chainID }

func (s HybridSigner) Equal(s2 Signer) bool {
	other, ok := s2.(HybridSigner)
	return ok && s.chainID.Cmp(other.chainID) == 0
}

// Hash returns the sign hash for a HybridTx (V, R, S, PQCSig excluded).
func (s HybridSigner) Hash(tx *Transaction) common.Hash {
	inner, ok := tx.inner.(*HybridTx)
	if !ok {
		return common.Hash{}
	}
	return inner.sigHash(s.chainID)
}

// Sender verifies ECDSA + ML-DSA, returns the ECDSA-recovered address.
func (s HybridSigner) Sender(tx *Transaction) (common.Address, error) {
	inner, ok := tx.inner.(*HybridTx)
	if !ok {
		return common.Address{}, ErrNotHybridTx
	}
	if inner.ChainID.Cmp(s.chainID) != 0 {
		return common.Address{}, ErrPQCChainIDMismatch
	}

	txHash := s.Hash(tx)

	// 1. ECDSA: recover sender address (reuses existing recoverPlain)
	ecdsaAddr, err := recoverPlain(txHash, inner.R, inner.S, inner.V, true)
	if err != nil {
		return common.Address{}, fmt.Errorf("%w: %v", ErrHybridECDSAFail, err)
	}

	// 2. ML-DSA: verify
	if inner.DSAProfile != s.cal.ProfileFor(pqc.TierStandard).Name {
		return common.Address{}, ErrInvalidPQCPublicKey
	}
	if err := s.cal.ValidateFields(pqc.TierStandard, inner.PublicKey, inner.PQCSig); err != nil {
		return common.Address{}, fmt.Errorf("%w: %v", ErrInvalidPQCPublicKey, err)
	}
	if !s.cal.DSAVerify(pqc.TierStandard, inner.PublicKey, txHash.Bytes(), inner.PQCSig) {
		return common.Address{}, ErrHybridMLDSAFail
	}

	return ecdsaAddr, nil
}

// SignatureValues returns the ECDSA v/r/s from the 65-byte sig.
func (s HybridSigner) SignatureValues(tx *Transaction, sig []byte) (r, sv, v *big.Int, err error) {
	if tx.Type() != HybridTxType {
		return nil, nil, nil, ErrNotHybridTx
	}
	if len(sig) != 65 {
		return nil, nil, nil, errors.New("wrong ECDSA sig length")
	}
	r = new(big.Int).SetBytes(sig[:32])
	sv = new(big.Int).SetBytes(sig[32:64])
	v = new(big.Int).SetBytes([]byte{sig[64]})
	return r, sv, v, nil
}

// SignHybridTx signs a HybridTx with ecdsaKey (32-byte scalar) and mldsaKey.
func SignHybridTx(tx *Transaction, s HybridSigner, ecdsaKey, mldsaKey []byte) (*Transaction, error) {
	inner, ok := tx.inner.(*HybridTx)
	if !ok {
		return nil, ErrNotHybridTx
	}
	mlPub, err := s.cal.DSAPublicFromSecret(pqc.TierStandard, mldsaKey)
	if err != nil {
		return nil, err
	}
	cpy := inner.copy().(*HybridTx)
	cpy.PublicKey = mlPub
	txHash := s.Hash(NewTx(cpy))

	// ECDSA sign
	ecPriv, err := crypto.ToECDSA(ecdsaKey)
	if err != nil {
		return nil, fmt.Errorf("hybrid: ecdsa key: %w", err)
	}
	ecSig, err := crypto.Sign(txHash.Bytes(), ecPriv)
	if err != nil {
		return nil, fmt.Errorf("hybrid: ecdsa sign: %w", err)
	}

	// ML-DSA sign
	mlSig, err := s.cal.DSASign(pqc.TierStandard, mldsaKey, txHash.Bytes())
	if err != nil {
		return nil, fmt.Errorf("hybrid: mldsa sign: %w", err)
	}
	cpy.R = new(big.Int).SetBytes(ecSig[:32])
	cpy.S = new(big.Int).SetBytes(ecSig[32:64])
	// recoverPlain expects v in {27, 28} (legacy format): add 27 to recovery ID.
	cpy.V = new(big.Int).SetInt64(int64(ecSig[64]) + 27)
	cpy.PQCSig = mlSig
	return NewTx(cpy), nil
}

// ── Batch verification ────────────────────────────────────────────────────────

// BatchResult holds the outcome for one transaction in a batch.
type BatchResult struct {
	Sender common.Address
	Err    error
}

// BatchVerifyPQCTx concurrently verifies a slice of PQCTx transactions.
// workers controls parallelism (0 = len(txs)).
func BatchVerifyPQCTx(txs []*Transaction, signer PQCSigner, workers int) []BatchResult {
	n := len(txs)
	if workers <= 0 || workers > n {
		workers = n
	}
	results := make([]BatchResult, n)
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	for i, tx := range txs {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, t *Transaction) {
			defer wg.Done()
			defer func() { <-sem }()
			addr, err := signer.Sender(t)
			results[idx] = BatchResult{Sender: addr, Err: err}
		}(i, tx)
	}
	wg.Wait()
	return results
}

// MakePQCSigner returns a PQCSigner for the given chain ID using pqc.Default.
func MakePQCSigner(chainID *big.Int) PQCSigner {
	return NewPQCSigner(chainID, nil)
}

// MakeHybridSigner returns a HybridSigner for the given chain ID using pqc.Default.
func MakeHybridSigner(chainID *big.Int) HybridSigner {
	return NewHybridSigner(chainID, nil)
}
