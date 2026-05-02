package pqc

import (
	"crypto/rand"
	"errors"
	"fmt"

	mlkem512 "github.com/cloudflare/circl/kem/mlkem/mlkem512"
)

// KEM errors.
var (
	ErrUnknownKEMProfile = errors.New("pqc: unknown KEM profile")
	ErrInvalidEncapsKey  = errors.New("pqc: invalid encapsulation key size")
	ErrInvalidDecapsKey  = errors.New("pqc: invalid decapsulation key size")
	ErrInvalidCiphertext = errors.New("pqc: invalid ciphertext size")
)

// KEMKeyGen generates an encapsulation/decapsulation keypair for the named profile.
func KEMKeyGen(profile string) (ek, dk []byte, err error) {
	p, ok := KEMProfiles[profile]
	if !ok {
		return nil, nil, fmt.Errorf("%w: %q", ErrUnknownKEMProfile, profile)
	}
	switch p.proxyImpl {
	case "mlkem512":
		pk, sk, e := mlkem512.GenerateKeyPair(rand.Reader)
		if e != nil {
			return nil, nil, fmt.Errorf("pqc: mlkem512 keygen: %w", e)
		}
		ekBuf := make([]byte, mlkem512.PublicKeySize)
		dkBuf := make([]byte, mlkem512.PrivateKeySize)
		pk.Pack(ekBuf)
		sk.Pack(dkBuf)
		return ekBuf, dkBuf, nil
	}
	return nil, nil, fmt.Errorf("pqc: unhandled proxy impl %q", p.proxyImpl)
}

// KEMEncapsulate encapsulates a shared secret to ek under the named profile.
// Returns (ciphertext, sharedSecret).
func KEMEncapsulate(profile string, ek []byte) (ct, ss []byte, err error) {
	p, ok := KEMProfiles[profile]
	if !ok {
		return nil, nil, fmt.Errorf("%w: %q", ErrUnknownKEMProfile, profile)
	}
	if len(ek) != p.EncapsKeySize {
		return nil, nil, fmt.Errorf("%w: got %d want %d", ErrInvalidEncapsKey, len(ek), p.EncapsKeySize)
	}
	switch p.proxyImpl {
	case "mlkem512":
		var pk mlkem512.PublicKey
		if err := pk.Unpack(ek); err != nil {
			return nil, nil, fmt.Errorf("pqc: mlkem512 unpack pk: %w", err)
		}
		ctBuf := make([]byte, mlkem512.CiphertextSize)
		ssBuf := make([]byte, mlkem512.SharedKeySize)
		pk.EncapsulateTo(ctBuf, ssBuf, nil)
		return ctBuf, ssBuf, nil
	}
	return nil, nil, fmt.Errorf("pqc: unhandled proxy impl %q", p.proxyImpl)
}

// KEMDecapsulate recovers the shared secret from ct using dk.
func KEMDecapsulate(profile string, dk, ct []byte) (ss []byte, err error) {
	p, ok := KEMProfiles[profile]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKEMProfile, profile)
	}
	if len(dk) != p.DecapsKeySize {
		return nil, fmt.Errorf("%w: got %d want %d", ErrInvalidDecapsKey, len(dk), p.DecapsKeySize)
	}
	if len(ct) != p.CiphertextSize {
		return nil, fmt.Errorf("%w: got %d want %d", ErrInvalidCiphertext, len(ct), p.CiphertextSize)
	}
	switch p.proxyImpl {
	case "mlkem512":
		var sk mlkem512.PrivateKey
		if err := sk.Unpack(dk); err != nil {
			return nil, fmt.Errorf("pqc: mlkem512 unpack sk: %w", err)
		}
		ssBuf := make([]byte, mlkem512.SharedKeySize)
		sk.DecapsulateTo(ssBuf, ct)
		return ssBuf, nil
	}
	return nil, fmt.Errorf("pqc: unhandled proxy impl %q", p.proxyImpl)
}
