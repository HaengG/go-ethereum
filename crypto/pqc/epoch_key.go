package pqc

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	"golang.org/x/crypto/hkdf"
)

// EpochKey is a TierConsensus signing keypair scoped to one PoA² epoch.
// Derived deterministically from a long-term master secret so the master
// secret is never used directly for signing.
type EpochKey struct {
	Epoch     uint64
	Profile   string // always ProfileConsensus
	PublicKey []byte
	SecretKey []byte
}

// EpochKeyManager derives and caches the active epoch signing key.
// The master secret is the only long-term secret stored on disk;
// epoch keys are derived on demand and zeroed when the epoch ends.
type EpochKeyManager struct {
	masterSecret []byte
	chainID      *big.Int
	current      *EpochKey
}

// NewEpochKeyManager creates a manager backed by masterSecret.
// masterSecret should be a high-entropy value (e.g. loaded from an encrypted keyfile).
func NewEpochKeyManager(masterSecret []byte, chainID *big.Int) *EpochKeyManager {
	return &EpochKeyManager{
		masterSecret: masterSecret,
		chainID:      chainID,
	}
}

// KeyForBlock returns the epoch key valid at blockNum, rotating automatically.
func (m *EpochKeyManager) KeyForBlock(blockNum, epochLength uint64) (*EpochKey, error) {
	epoch := blockNum / epochLength
	if m.current == nil || m.current.Epoch != epoch {
		if err := m.rotate(epoch); err != nil {
			return nil, err
		}
	}
	return m.current, nil
}

// rotate derives and installs a new epoch key, zeroing the previous one.
func (m *EpochKeyManager) rotate(epoch uint64) error {
	if m.current != nil {
		SecureZero(m.current.SecretKey)
	}
	key, err := DeriveEpochKey(m.masterSecret, m.chainID, epoch)
	if err != nil {
		return err
	}
	m.current = key
	return nil
}

// DeriveEpochKey derives a deterministic TierConsensus keypair for epoch.
// Uses HKDF-SHA256 with an epoch-specific info string so each epoch gets
// a unique key even if the master secret is the same.
func DeriveEpochKey(masterSecret []byte, chainID *big.Int, epoch uint64) (*EpochKey, error) {
	info := epochInfo(chainID, epoch)
	r := hkdf.New(sha256.New, masterSecret, nil, info)
	seed := make([]byte, 32)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, fmt.Errorf("pqc: epoch key hkdf: %w", err)
	}
	pub, sec, err := DSAKeyGenFromSeed(ProfileConsensus, seed)
	if err != nil {
		return nil, fmt.Errorf("pqc: epoch key gen: %w", err)
	}
	SecureZero(seed)
	return &EpochKey{Epoch: epoch, Profile: ProfileConsensus, PublicKey: pub, SecretKey: sec}, nil
}

// SecureZero overwrites b with zeros to scrub key material from memory.
func SecureZero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// epochInfo builds the HKDF info string for a specific epoch.
// Format: "purechain-epoch-consensus" (25B) || chainID (8B, big-endian) || epoch (8B, big-endian)
func epochInfo(chainID *big.Int, epoch uint64) []byte {
	label := []byte("purechain-epoch-consensus")
	buf := make([]byte, len(label)+16)
	copy(buf, label)
	// chainID: use last 8 bytes (sufficient for any realistic chain ID)
	cb := chainID.Bytes()
	if len(cb) > 8 {
		cb = cb[len(cb)-8:]
	}
	copy(buf[len(label)+8-len(cb):len(label)+8], cb)
	binary.BigEndian.PutUint64(buf[len(label)+8:], epoch)
	return buf
}
