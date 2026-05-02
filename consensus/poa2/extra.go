package poa2

import (
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	pqc "github.com/ethereum/go-ethereum/crypto/pqc"
)

// ValidatorRole defines the role of a validator in the PoA² network.
type ValidatorRole uint8

const (
	RoleActive    ValidatorRole = 0x01 // Full block-producing validator
	RoleStandby   ValidatorRole = 0x02 // Backup validator, promoted on active failure
	RoleRedundant ValidatorRole = 0x03 // Observer-only, no consensus participation
)

const (
	extraVanity = 32 // bytes reserved for signer vanity at extra-data prefix
	extraSeal   = 65 // bytes for ECDSA signature at extra-data suffix (legacy)

	// validatorEntrySize is the byte width of one ValidatorEntry in epoch extra-data.
	// Layout: [Address 20B][Role 1B][PubKeyHash 32B]
	// PubKeyHash stores Keccak256(ML-DSA pubKey) once PQC is active.
	validatorEntrySize = common.AddressLength + 1 + 32
)

// PQC consensus seal sizes (TierConsensus = mldsa44 proxy until Phase 1-B).
var (
	pqcConsensusPubKeySize = pqc.DSAProfiles[pqc.ProfileConsensus].PublicKeySize // 1312
	pqcConsensusSigSize    = pqc.DSAProfiles[pqc.ProfileConsensus].SignatureSize  // 2420
	pqcConsensusSealSize   = pqcConsensusPubKeySize + pqcConsensusSigSize         // 3732
)

// isPQCSeal returns true if extra-data carries a PQC seal (pubkey+sig) at the tail.
// It distinguishes PQC (3732-byte seal) from legacy ECDSA (65-byte seal) by checking
// that the body between vanity and seal is a multiple of validatorEntrySize.
func isPQCSeal(extra []byte) bool {
	if len(extra) < extraVanity+pqcConsensusSealSize {
		return false
	}
	return (len(extra)-extraVanity-pqcConsensusSealSize)%validatorEntrySize == 0
}

// detectSealSize returns pqcConsensusSealSize for PQC-sealed blocks, extraSeal otherwise.
func detectSealSize(extra []byte) int {
	if isPQCSeal(extra) {
		return pqcConsensusSealSize
	}
	return extraSeal
}

// ValidatorEntry encodes a validator's identity and role in the epoch extra-data.
type ValidatorEntry struct {
	Address  common.Address
	Role     ValidatorRole
	Reserved [32]byte // zero-filled in Phase 1; ML-DSA pubkey hash in Phase 2
}

// encodeValidatorEntry serialises one entry into a 53-byte slice.
func encodeValidatorEntry(e ValidatorEntry) []byte {
	buf := make([]byte, validatorEntrySize)
	copy(buf[:common.AddressLength], e.Address[:])
	buf[common.AddressLength] = byte(e.Role)
	copy(buf[common.AddressLength+1:], e.Reserved[:])
	return buf
}

// decodeValidatorEntry deserialises 53 bytes into a ValidatorEntry.
func decodeValidatorEntry(b []byte) (ValidatorEntry, error) {
	if len(b) < validatorEntrySize {
		return ValidatorEntry{}, errors.New("validator entry too short")
	}
	var e ValidatorEntry
	copy(e.Address[:], b[:common.AddressLength])
	e.Role = ValidatorRole(b[common.AddressLength])
	copy(e.Reserved[:], b[common.AddressLength+1:common.AddressLength+1+32])
	return e, nil
}

// EncodeEpochExtra builds the epoch block extra-data:
//
//	[VANITY 32B][ValidatorEntry × N][SEAL 65B placeholder]
//
// The caller must fill the SEAL placeholder before finalising the block.
func EncodeEpochExtra(vanity []byte, validators []ValidatorEntry) []byte {
	// vanity must be exactly extraVanity bytes
	van := make([]byte, extraVanity)
	copy(van, vanity)

	body := make([]byte, len(validators)*validatorEntrySize)
	for i, v := range validators {
		copy(body[i*validatorEntrySize:], encodeValidatorEntry(v))
	}

	result := make([]byte, extraVanity+len(body)+extraSeal)
	copy(result, van)
	copy(result[extraVanity:], body)
	// seal placeholder remains zero; filled by Seal()
	return result
}

// EncodeNonEpochExtra builds the non-epoch block extra-data:
//
//	[VANITY 32B][SEAL 65B placeholder]
func EncodeNonEpochExtra(vanity []byte) []byte {
	result := make([]byte, extraVanity+extraSeal)
	copy(result, vanity)
	return result
}

// DecodeEpochExtra parses the ValidatorEntry list from an epoch block's extra-data.
// Handles both ECDSA (65-byte seal) and PQC (3732-byte seal) blocks automatically.
func DecodeEpochExtra(extra []byte) ([]ValidatorEntry, error) {
	sealSize := detectSealSize(extra)
	if len(extra) < extraVanity+sealSize {
		return nil, errors.New("epoch extra-data too short")
	}
	body := extra[extraVanity : len(extra)-sealSize]
	if len(body)%validatorEntrySize != 0 {
		return nil, errors.New("epoch extra-data body not a multiple of validatorEntrySize")
	}
	n := len(body) / validatorEntrySize
	entries := make([]ValidatorEntry, n)
	for i := range entries {
		e, err := decodeValidatorEntry(body[i*validatorEntrySize:])
		if err != nil {
			return nil, err
		}
		entries[i] = e
	}
	return entries, nil
}

// SealIntoExtra copies a 65-byte ECDSA signature into the seal slot at the
// tail of an already-allocated extra-data slice (legacy ECDSA path).
func SealIntoExtra(extra []byte, sig []byte) []byte {
	out := make([]byte, len(extra))
	copy(out, extra)
	copy(out[len(out)-extraSeal:], sig)
	return out
}

// validatorBodyLen returns the byte count of the validator list body in an
// epoch block's extra-data (total minus vanity and dynamic seal).
func validatorBodyLen(extra []byte) int {
	return len(extra) - extraVanity - detectSealSize(extra)
}

// ── PQC seal helpers ──────────────────────────────────────────────────────────

// EncodeNonEpochExtraPQC builds PQC non-epoch extra: [VANITY 32B][PQC_SEAL_PLACEHOLDER].
func EncodeNonEpochExtraPQC(vanity []byte) []byte {
	result := make([]byte, extraVanity+pqcConsensusSealSize)
	van := make([]byte, extraVanity)
	copy(van, vanity)
	copy(result, van)
	return result
}

// EncodeEpochExtraPQC builds PQC epoch extra: [VANITY 32B][ValidatorEntries][PQC_SEAL_PLACEHOLDER].
func EncodeEpochExtraPQC(vanity []byte, validators []ValidatorEntry) []byte {
	van := make([]byte, extraVanity)
	copy(van, vanity)
	body := make([]byte, len(validators)*validatorEntrySize)
	for i, v := range validators {
		copy(body[i*validatorEntrySize:], encodeValidatorEntry(v))
	}
	result := make([]byte, extraVanity+len(body)+pqcConsensusSealSize)
	copy(result, van)
	copy(result[extraVanity:], body)
	return result
}

// SealIntoPQCExtra embeds pubKey || sig at the tail of a PQC extra-data slice.
// Layout tail: [pubKey pqcConsensusPubKeySize][sig pqcConsensusSigSize]
func SealIntoPQCExtra(extra []byte, pubKey, sig []byte) ([]byte, error) {
	if len(pubKey) != pqcConsensusPubKeySize {
		return nil, fmt.Errorf("poa2: pqc pubkey size %d, want %d", len(pubKey), pqcConsensusPubKeySize)
	}
	if len(sig) != pqcConsensusSigSize {
		return nil, fmt.Errorf("poa2: pqc sig size %d, want %d", len(sig), pqcConsensusSigSize)
	}
	if len(extra) < extraVanity+pqcConsensusSealSize {
		return nil, errors.New("poa2: extra-data too short for PQC seal")
	}
	out := make([]byte, len(extra))
	copy(out, extra)
	pkStart := len(out) - pqcConsensusSigSize - pqcConsensusPubKeySize
	copy(out[pkStart:], pubKey)
	copy(out[pkStart+pqcConsensusPubKeySize:], sig)
	return out, nil
}

// ExtractPQCSeal returns (pubKey, sig) from the tail of a PQC-sealed extra-data.
func ExtractPQCSeal(extra []byte) (pubKey, sig []byte, err error) {
	if !isPQCSeal(extra) {
		return nil, nil, errors.New("poa2: not a PQC-sealed extra-data")
	}
	sigStart := len(extra) - pqcConsensusSigSize
	sig = make([]byte, pqcConsensusSigSize)
	pubKey = make([]byte, pqcConsensusPubKeySize)
	copy(sig, extra[sigStart:])
	copy(pubKey, extra[sigStart-pqcConsensusPubKeySize:sigStart])
	return pubKey, sig, nil
}
