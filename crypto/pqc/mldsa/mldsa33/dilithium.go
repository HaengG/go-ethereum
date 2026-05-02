// Package mldsa33 implements the PC-DSA-Consensus ML-DSA variant (K=3, L=3).
// It provides the same API surface as circl's mldsa44 package.
package mldsa33

import (
	"crypto"
	cryptoRand "crypto/rand"
	"errors"
	"io"

	common "github.com/ethereum/go-ethereum/crypto/pqc/mldsa/common"
	"github.com/ethereum/go-ethereum/crypto/pqc/mldsa/mldsa33/internal"
)

const (
	// SeedSize is the size of the seed for NewKeyFromSeed.
	SeedSize = common.SeedSize

	// PublicKeySize is the size of a packed PublicKey.
	PublicKeySize = internal.PublicKeySize

	// PrivateKeySize is the size of a packed PrivateKey.
	PrivateKeySize = internal.PrivateKeySize

	// SignatureSize is the size of a signature.
	SignatureSize = internal.SignatureSize
)

// PublicKey is the type of a PC-DSA-Consensus public key.
type PublicKey internal.PublicKey

// PrivateKey is the type of a PC-DSA-Consensus private key.
type PrivateKey internal.PrivateKey

// GenerateKey generates a public/private key pair using entropy from rand.
// If rand is nil, crypto/rand.Reader is used.
func GenerateKey(rand io.Reader) (*PublicKey, *PrivateKey, error) {
	pk, sk, err := internal.GenerateKey(rand)
	return (*PublicKey)(pk), (*PrivateKey)(sk), err
}

// NewKeyFromSeed derives a public/private key pair from the given seed.
func NewKeyFromSeed(seed *[SeedSize]byte) (*PublicKey, *PrivateKey) {
	pk, sk := internal.NewKeyFromSeed(seed)
	return (*PublicKey)(pk), (*PrivateKey)(sk)
}

// SignTo signs msg and writes the signature into sig (must be ≥ SignatureSize).
// ctx is the optional context string (≤255 bytes, nil == empty).
func SignTo(sk *PrivateKey, msg, ctx []byte, randomized bool, sig []byte) error {
	var rnd [32]byte
	if randomized {
		if _, err := cryptoRand.Read(rnd[:]); err != nil {
			return err
		}
	}
	if len(ctx) > 255 {
		return errors.New("mldsa33: context too long")
	}
	internal.SignTo(
		(*internal.PrivateKey)(sk),
		func(w io.Writer) {
			_, _ = w.Write([]byte{0, byte(len(ctx))})
			if ctx != nil {
				_, _ = w.Write(ctx)
			}
			_, _ = w.Write(msg)
		},
		rnd,
		sig,
	)
	return nil
}

// Verify checks whether sig is a valid signature by pk on msg with context ctx.
func Verify(pk *PublicKey, msg, ctx, sig []byte) bool {
	if len(ctx) > 255 {
		return false
	}
	return internal.Verify(
		(*internal.PublicKey)(pk),
		func(w io.Writer) {
			_, _ = w.Write([]byte{0, byte(len(ctx))})
			if ctx != nil {
				_, _ = w.Write(ctx)
			}
			_, _ = w.Write(msg)
		},
		sig,
	)
}

// Unpack sets pk to the public key encoded in buf.
func (pk *PublicKey) Unpack(buf *[PublicKeySize]byte) {
	(*internal.PublicKey)(pk).Unpack(buf)
}

// Unpack sets sk to the private key encoded in buf.
func (sk *PrivateKey) Unpack(buf *[PrivateKeySize]byte) {
	(*internal.PrivateKey)(sk).Unpack(buf)
}

// Pack packs the public key into buf.
func (pk *PublicKey) Pack(buf *[PublicKeySize]byte) {
	(*internal.PublicKey)(pk).Pack(buf)
}

// Pack packs the private key into buf.
func (sk *PrivateKey) Pack(buf *[PrivateKeySize]byte) {
	(*internal.PrivateKey)(sk).Pack(buf)
}

// Bytes returns the packed public key.
func (pk *PublicKey) Bytes() []byte {
	var buf [PublicKeySize]byte
	pk.Pack(&buf)
	return buf[:]
}

// Bytes returns the packed private key.
func (sk *PrivateKey) Bytes() []byte {
	var buf [PrivateKeySize]byte
	sk.Pack(&buf)
	return buf[:]
}

// MarshalBinary packs the public key.
func (pk *PublicKey) MarshalBinary() ([]byte, error) { return pk.Bytes(), nil }

// MarshalBinary packs the private key.
func (sk *PrivateKey) MarshalBinary() ([]byte, error) { return sk.Bytes(), nil }

// UnmarshalBinary unpacks the public key from data.
func (pk *PublicKey) UnmarshalBinary(data []byte) error {
	if len(data) != PublicKeySize {
		return errors.New("mldsa33: packed public key must be PublicKeySize bytes")
	}
	var buf [PublicKeySize]byte
	copy(buf[:], data)
	pk.Unpack(&buf)
	return nil
}

// UnmarshalBinary unpacks the private key from data.
func (sk *PrivateKey) UnmarshalBinary(data []byte) error {
	if len(data) != PrivateKeySize {
		return errors.New("mldsa33: packed private key must be PrivateKeySize bytes")
	}
	var buf [PrivateKeySize]byte
	copy(buf[:], data)
	sk.Unpack(&buf)
	return nil
}

// Seed returns the seed used to generate the private key, or nil if unavailable.
func (sk *PrivateKey) Seed() []byte {
	return (*internal.PrivateKey)(sk).Seed()
}

// Public computes the public key corresponding to sk (implements crypto.Signer).
func (sk *PrivateKey) Public() crypto.PublicKey {
	return (*PublicKey)((*internal.PrivateKey)(sk).Public())
}

// Sign implements crypto.Signer.
func (sk *PrivateKey) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("mldsa33: cannot sign hashed message")
	}
	ret := make([]byte, SignatureSize)
	if err := SignTo(sk, msg, nil, false, ret); err != nil {
		return nil, err
	}
	return ret, nil
}
