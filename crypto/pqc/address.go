package pqc

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// PubkeyToAddress derives a 20-byte Ethereum address from an ML-DSA public key.
// Uses Keccak-256(pubKey)[12:] — identical derivation path to ECDSA.
func PubkeyToAddress(pubKey []byte) common.Address {
	hash := crypto.Keccak256(pubKey)
	var addr common.Address
	copy(addr[:], hash[12:])
	return addr
}

// PubkeyHash returns the Keccak-256 hash of the public key (used in epoch extraData).
func PubkeyHash(pubKey []byte) common.Hash {
	return common.BytesToHash(crypto.Keccak256(pubKey))
}
