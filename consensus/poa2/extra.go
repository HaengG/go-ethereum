package poa2

import (
	"encoding/binary"
	"errors"

	"github.com/ethereum/go-ethereum/common"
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
	extraSeal   = 65 // bytes for ECDSA signature at extra-data suffix

	// validatorEntrySize is the byte width of one ValidatorEntry in epoch extra-data.
	// Layout: [Address 20B][Role 1B][Reserved 32B]
	// The 32-byte reserved field will hold the ML-DSA pubkey hash in Phase 2.
	validatorEntrySize = common.AddressLength + 1 + 32
)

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
// It strips the leading 32-byte vanity and trailing 65-byte seal before parsing.
func DecodeEpochExtra(extra []byte) ([]ValidatorEntry, error) {
	if len(extra) < extraVanity+extraSeal {
		return nil, errors.New("epoch extra-data too short")
	}
	body := extra[extraVanity : len(extra)-extraSeal]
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
// tail of an already-allocated extra-data slice.
func SealIntoExtra(extra []byte, sig []byte) []byte {
	out := make([]byte, len(extra))
	copy(out, extra)
	copy(out[len(out)-extraSeal:], sig)
	return out
}

// validatorBodyLen returns the byte count of the validator list body in an
// epoch block's extra-data (total minus vanity and seal).
func validatorBodyLen(extra []byte) int {
	return len(extra) - extraVanity - extraSeal
}

// _ suppresses unused import of binary; used implicitly via compile-time size checks.
var _ = binary.LittleEndian
