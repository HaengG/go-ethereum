package pqc

import (
	"crypto/rand"
	"errors"
	"fmt"

	mldsa44 "github.com/cloudflare/circl/sign/mldsa/mldsa44"
	mldsa65 "github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// DSA errors.
var (
	ErrUnknownProfile      = errors.New("pqc: unknown DSA profile")
	ErrInvalidPublicKey    = errors.New("pqc: invalid public key size")
	ErrInvalidSecretKey    = errors.New("pqc: invalid secret key size")
	ErrInvalidSignature    = errors.New("pqc: invalid signature size")
)

// DSAKeyGen generates a keypair for the named DSA profile.
func DSAKeyGen(profile string) (pubKey, secKey []byte, err error) {
	p, ok := DSAProfiles[profile]
	if !ok {
		return nil, nil, fmt.Errorf("%w: %q", ErrUnknownProfile, profile)
	}
	switch p.proxyImpl {
	case "mldsa44":
		pk, sk, e := mldsa44.GenerateKey(rand.Reader)
		if e != nil {
			return nil, nil, fmt.Errorf("pqc: mldsa44 keygen: %w", e)
		}
		return pk.Bytes(), sk.Bytes(), nil
	case "mldsa65":
		pk, sk, e := mldsa65.GenerateKey(rand.Reader)
		if e != nil {
			return nil, nil, fmt.Errorf("pqc: mldsa65 keygen: %w", e)
		}
		return pk.Bytes(), sk.Bytes(), nil
	}
	return nil, nil, fmt.Errorf("pqc: unhandled proxy impl %q", p.proxyImpl)
}

// DSAKeyGenFromSeed derives a deterministic keypair from a 32-byte seed.
// Used by EpochKeyManager to produce per-epoch signing keys.
func DSAKeyGenFromSeed(profile string, seed []byte) (pubKey, secKey []byte, err error) {
	p, ok := DSAProfiles[profile]
	if !ok {
		return nil, nil, fmt.Errorf("%w: %q", ErrUnknownProfile, profile)
	}
	if len(seed) < 32 {
		return nil, nil, errors.New("pqc: seed must be at least 32 bytes")
	}
	switch p.proxyImpl {
	case "mldsa44":
		var s [mldsa44.SeedSize]byte
		copy(s[:], seed)
		pk, sk := mldsa44.NewKeyFromSeed(&s)
		return pk.Bytes(), sk.Bytes(), nil
	case "mldsa65":
		var s [mldsa65.SeedSize]byte
		copy(s[:], seed)
		pk, sk := mldsa65.NewKeyFromSeed(&s)
		return pk.Bytes(), sk.Bytes(), nil
	}
	return nil, nil, fmt.Errorf("pqc: unhandled proxy impl %q", p.proxyImpl)
}

// DSASign signs message with secKey under the named profile.
// Signing is deterministic (randomized=false, ctx=nil).
func DSASign(profile string, secKey, message []byte) ([]byte, error) {
	p, ok := DSAProfiles[profile]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProfile, profile)
	}
	if len(secKey) != p.SecretKeySize {
		return nil, fmt.Errorf("%w: got %d want %d", ErrInvalidSecretKey, len(secKey), p.SecretKeySize)
	}
	switch p.proxyImpl {
	case "mldsa44":
		var sk mldsa44.PrivateKey
		if err := sk.UnmarshalBinary(secKey); err != nil {
			return nil, fmt.Errorf("pqc: mldsa44 unpack sk: %w", err)
		}
		sig := make([]byte, mldsa44.SignatureSize)
		if err := mldsa44.SignTo(&sk, message, nil, false, sig); err != nil {
			return nil, fmt.Errorf("pqc: mldsa44 sign: %w", err)
		}
		return sig, nil
	case "mldsa65":
		var sk mldsa65.PrivateKey
		if err := sk.UnmarshalBinary(secKey); err != nil {
			return nil, fmt.Errorf("pqc: mldsa65 unpack sk: %w", err)
		}
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(&sk, message, nil, false, sig); err != nil {
			return nil, fmt.Errorf("pqc: mldsa65 sign: %w", err)
		}
		return sig, nil
	}
	return nil, fmt.Errorf("pqc: unhandled proxy impl %q", p.proxyImpl)
}

// DSAVerify verifies sig against pubKey and message under the named profile.
func DSAVerify(profile string, pubKey, message, sig []byte) bool {
	p, ok := DSAProfiles[profile]
	if !ok {
		return false
	}
	if len(pubKey) != p.PublicKeySize || len(sig) != p.SignatureSize {
		return false
	}
	switch p.proxyImpl {
	case "mldsa44":
		var pk mldsa44.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return false
		}
		return mldsa44.Verify(&pk, message, nil, sig)
	case "mldsa65":
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return false
		}
		return mldsa65.Verify(&pk, message, nil, sig)
	}
	return false
}

// DSAPublicFromSecret extracts the public key from a secret key.
func DSAPublicFromSecret(profile string, secKey []byte) ([]byte, error) {
	p, ok := DSAProfiles[profile]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProfile, profile)
	}
	if len(secKey) != p.SecretKeySize {
		return nil, fmt.Errorf("%w: got %d want %d", ErrInvalidSecretKey, len(secKey), p.SecretKeySize)
	}
	switch p.proxyImpl {
	case "mldsa44":
		var sk mldsa44.PrivateKey
		if err := sk.UnmarshalBinary(secKey); err != nil {
			return nil, err
		}
		return sk.Public().(*mldsa44.PublicKey).Bytes(), nil
	case "mldsa65":
		var sk mldsa65.PrivateKey
		if err := sk.UnmarshalBinary(secKey); err != nil {
			return nil, err
		}
		return sk.Public().(*mldsa65.PublicKey).Bytes(), nil
	}
	return nil, fmt.Errorf("pqc: unhandled proxy impl %q", p.proxyImpl)
}

// ValidateDSAFields checks profile existence and field sizes without verifying.
func ValidateDSAFields(profile string, pubKey, sig []byte) error {
	p, ok := DSAProfiles[profile]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownProfile, profile)
	}
	if len(pubKey) != p.PublicKeySize {
		return fmt.Errorf("%w: got %d want %d", ErrInvalidPublicKey, len(pubKey), p.PublicKeySize)
	}
	if len(sig) != p.SignatureSize {
		return fmt.Errorf("%w: got %d want %d", ErrInvalidSignature, len(sig), p.SignatureSize)
	}
	return nil
}
