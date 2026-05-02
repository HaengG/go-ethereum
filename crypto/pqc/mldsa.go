package pqc

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/crypto/pqc/mldsa/mldsa33"
	"github.com/ethereum/go-ethereum/crypto/pqc/mldsa/mldsa54"
)

// DSA errors.
var (
	ErrUnknownProfile   = errors.New("pqc: unknown DSA profile")
	ErrInvalidPublicKey = errors.New("pqc: invalid public key size")
	ErrInvalidSecretKey = errors.New("pqc: invalid secret key size")
	ErrInvalidSignature = errors.New("pqc: invalid signature size")
)

// DSAKeyGen generates a keypair for the named DSA profile.
func DSAKeyGen(profile string) (pubKey, secKey []byte, err error) {
	p, ok := DSAProfiles[profile]
	if !ok {
		return nil, nil, fmt.Errorf("%w: %q", ErrUnknownProfile, profile)
	}
	switch p.proxyImpl {
	case "mldsa33":
		pk, sk, e := mldsa33.GenerateKey(rand.Reader)
		if e != nil {
			return nil, nil, fmt.Errorf("pqc: mldsa33 keygen: %w", e)
		}
		return pk.Bytes(), sk.Bytes(), nil
	case "mldsa54":
		pk, sk, e := mldsa54.GenerateKey(rand.Reader)
		if e != nil {
			return nil, nil, fmt.Errorf("pqc: mldsa54 keygen: %w", e)
		}
		return pk.Bytes(), sk.Bytes(), nil
	}
	return nil, nil, fmt.Errorf("pqc: unhandled proxy impl %q", p.proxyImpl)
}

// DSAKeyGenFromSeed derives a deterministic keypair from a 32-byte seed.
func DSAKeyGenFromSeed(profile string, seed []byte) (pubKey, secKey []byte, err error) {
	p, ok := DSAProfiles[profile]
	if !ok {
		return nil, nil, fmt.Errorf("%w: %q", ErrUnknownProfile, profile)
	}
	if len(seed) < 32 {
		return nil, nil, errors.New("pqc: seed must be at least 32 bytes")
	}
	switch p.proxyImpl {
	case "mldsa33":
		var s [mldsa33.SeedSize]byte
		copy(s[:], seed)
		pk, sk := mldsa33.NewKeyFromSeed(&s)
		return pk.Bytes(), sk.Bytes(), nil
	case "mldsa54":
		var s [mldsa54.SeedSize]byte
		copy(s[:], seed)
		pk, sk := mldsa54.NewKeyFromSeed(&s)
		return pk.Bytes(), sk.Bytes(), nil
	}
	return nil, nil, fmt.Errorf("pqc: unhandled proxy impl %q", p.proxyImpl)
}

// DSASign signs message with secKey under the named profile.
func DSASign(profile string, secKey, message []byte) ([]byte, error) {
	p, ok := DSAProfiles[profile]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProfile, profile)
	}
	if len(secKey) != p.SecretKeySize {
		return nil, fmt.Errorf("%w: got %d want %d", ErrInvalidSecretKey, len(secKey), p.SecretKeySize)
	}
	switch p.proxyImpl {
	case "mldsa33":
		var sk mldsa33.PrivateKey
		if err := sk.UnmarshalBinary(secKey); err != nil {
			return nil, fmt.Errorf("pqc: mldsa33 unpack sk: %w", err)
		}
		sig := make([]byte, mldsa33.SignatureSize)
		if err := mldsa33.SignTo(&sk, message, nil, false, sig); err != nil {
			return nil, fmt.Errorf("pqc: mldsa33 sign: %w", err)
		}
		return sig, nil
	case "mldsa54":
		var sk mldsa54.PrivateKey
		if err := sk.UnmarshalBinary(secKey); err != nil {
			return nil, fmt.Errorf("pqc: mldsa54 unpack sk: %w", err)
		}
		sig := make([]byte, mldsa54.SignatureSize)
		if err := mldsa54.SignTo(&sk, message, nil, false, sig); err != nil {
			return nil, fmt.Errorf("pqc: mldsa54 sign: %w", err)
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
	case "mldsa33":
		var pk mldsa33.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return false
		}
		return mldsa33.Verify(&pk, message, nil, sig)
	case "mldsa54":
		var pk mldsa54.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return false
		}
		return mldsa54.Verify(&pk, message, nil, sig)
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
	case "mldsa33":
		var sk mldsa33.PrivateKey
		if err := sk.UnmarshalBinary(secKey); err != nil {
			return nil, err
		}
		return sk.Public().(*mldsa33.PublicKey).Bytes(), nil
	case "mldsa54":
		var sk mldsa54.PrivateKey
		if err := sk.UnmarshalBinary(secKey); err != nil {
			return nil, err
		}
		return sk.Public().(*mldsa54.PublicKey).Bytes(), nil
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
