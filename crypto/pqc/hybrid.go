package pqc

import (
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/crypto"
)

const ecdsaSigSize = 65

var (
	ErrHybridSigTooShort = errors.New("pqc: hybrid signature too short")
)

// HybridSign produces a concatenated ECDSA(65B) || ML-DSA signature.
// ecdsaKey is the 32-byte ECDSA private key scalar.
func HybridSign(ecdsaKey []byte, tier SecurityTier, mldsaKey, msg []byte) ([]byte, error) {
	profile := profileForTier(tier)

	privKey, err := crypto.ToECDSA(ecdsaKey)
	if err != nil {
		return nil, fmt.Errorf("pqc: hybrid ecdsa key: %w", err)
	}
	ecdsaSig, err := crypto.Sign(msg, privKey)
	if err != nil {
		return nil, fmt.Errorf("pqc: hybrid ecdsa sign: %w", err)
	}
	mldsaSig, err := DSASign(profile, mldsaKey, msg)
	if err != nil {
		return nil, fmt.Errorf("pqc: hybrid mldsa sign: %w", err)
	}

	result := make([]byte, ecdsaSigSize+len(mldsaSig))
	copy(result[:ecdsaSigSize], ecdsaSig)
	copy(result[ecdsaSigSize:], mldsaSig)
	return result, nil
}

// HybridVerify verifies a concatenated ECDSA || ML-DSA signature.
// Both must pass (AND security model). ecdsaPub is the 64-byte uncompressed
// public key (without 0x04 prefix) or 65-byte with prefix.
func HybridVerify(ecdsaPub []byte, tier SecurityTier, mldsaPub, msg, sig []byte) bool {
	profile := profileForTier(tier)
	p, ok := DSAProfiles[profile]
	if !ok {
		return false
	}
	if len(sig) < ecdsaSigSize+p.SignatureSize {
		return false
	}

	ecdsaPart := sig[:ecdsaSigSize]
	mldsaPart := sig[ecdsaSigSize : ecdsaSigSize+p.SignatureSize]

	// ECDSA: recover public key and compare
	recovered, err := crypto.Ecrecover(msg, ecdsaPart)
	if err != nil {
		return false
	}
	// recovered is 65 bytes (0x04 prefix); normalize ecdsaPub for comparison
	var want []byte
	switch len(ecdsaPub) {
	case 64:
		want = append([]byte{0x04}, ecdsaPub...)
	case 65:
		want = ecdsaPub
	default:
		return false
	}
	if len(recovered) != 65 {
		return false
	}
	for i := range recovered {
		if recovered[i] != want[i] {
			return false
		}
	}

	return DSAVerify(profile, mldsaPub, msg, mldsaPart)
}

// SplitHybridSig splits a hybrid signature into ECDSA and ML-DSA parts.
func SplitHybridSig(sig []byte, tier SecurityTier) (ecdsaSig, mldsaSig []byte, err error) {
	profile := profileForTier(tier)
	p, ok := DSAProfiles[profile]
	if !ok {
		return nil, nil, fmt.Errorf("%w: %q", ErrUnknownProfile, profile)
	}
	if len(sig) < ecdsaSigSize+p.SignatureSize {
		return nil, nil, ErrHybridSigTooShort
	}
	return sig[:ecdsaSigSize], sig[ecdsaSigSize : ecdsaSigSize+p.SignatureSize], nil
}

// profileForTier resolves tier → profile name using default mappings.
// Upper layers that hold a Config should call Config.profileFor instead.
func profileForTier(tier SecurityTier) string {
	if name, ok := defaultTierProfiles[tier]; ok {
		return name
	}
	return ProfileStandard
}
