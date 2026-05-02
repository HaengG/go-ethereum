// Package pqc implements the PQC Crypto Abstraction Layer (PQC-CAL) for PureChain.
//
// Architecture:
//
//	Upper layers (TX, consensus, P2P) reference only SecurityTier values —
//	never raw algorithm parameters or NIST level numbers. The TieredCAL
//	interface maps each tier to a DSA profile, enabling a surgical swap
//	when Phase 1-B (circl fork with custom parameters) lands.
//
//	TierConsensus → ProfileConsensus (PC-DSA-Consensus, proxy: mldsa44)
//	TierStandard  → ProfileStandard  (PC-DSA-Standard,  proxy: mldsa65)
//	KEM session   → ProfileKEMSession (PC-KEM-Session,  proxy: mlkem512)
package pqc

import (
	"fmt"

	"github.com/ethereum/go-ethereum/common"
)

// TieredCAL is the Post-Quantum Crypto Abstraction Layer interface.
// All PQC operations are routed through this interface; callers never
// reference DSA profiles or circl packages directly.
type TieredCAL interface {
	// DSAKeyGen generates a keypair for the given security tier.
	DSAKeyGen(tier SecurityTier) (pubKey, secKey []byte, err error)

	// DSASign signs message with secKey at the given tier.
	DSASign(tier SecurityTier, secKey, message []byte) (sig []byte, err error)

	// DSAVerify verifies sig against pubKey and message at the given tier.
	DSAVerify(tier SecurityTier, pubKey, message, sig []byte) bool

	// DSAPublicFromSecret extracts the public key bytes from secKey.
	DSAPublicFromSecret(tier SecurityTier, secKey []byte) ([]byte, error)

	// ValidateFields checks pubKey and sig sizes for the given tier.
	ValidateFields(tier SecurityTier, pubKey, sig []byte) error

	// KEMKeyGen generates an encapsulation/decapsulation keypair (session KEM).
	KEMKeyGen() (ek, dk []byte, err error)

	// KEMEncapsulate encapsulates a shared secret to the recipient's ek.
	KEMEncapsulate(ek []byte) (ct, ss []byte, err error)

	// KEMDecapsulate recovers the shared secret from ct using dk.
	KEMDecapsulate(dk, ct []byte) (ss []byte, err error)

	// HybridSign produces ECDSA(65B) || ML-DSA concatenated signature.
	HybridSign(ecdsaKey []byte, tier SecurityTier, mldsaKey, msg []byte) ([]byte, error)

	// HybridVerify verifies a concatenated ECDSA || ML-DSA signature.
	HybridVerify(ecdsaPub []byte, tier SecurityTier, mldsaPub, msg, sig []byte) bool

	// PubkeyToAddress derives the 20-byte Ethereum address from a DSA public key.
	PubkeyToAddress(pubKey []byte) common.Address

	// ProfileFor returns the DSAProfile metadata for the given tier.
	ProfileFor(tier SecurityTier) DSAProfile

	// KEMProfileInfo returns the KEMProfile metadata.
	KEMProfileInfo() KEMProfile
}

// defaultTieredCAL is the standard TieredCAL backed by circl proxies.
// Construct via NewTieredCAL; use Default for the process-wide singleton.
type defaultTieredCAL struct {
	cfg *Config
}

// NewTieredCAL creates a TieredCAL using the provided chain config.
// Pass nil to use package-level defaults (DefaultConfig).
func NewTieredCAL(cfg *Config) TieredCAL {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	return &defaultTieredCAL{cfg: cfg}
}

// Default is the process-wide TieredCAL singleton using DefaultConfig.
// Replace it via Default = NewTieredCAL(chainConfig.PQCConfig) at node startup.
var Default TieredCAL = NewTieredCAL(nil)

// ── DSA ──────────────────────────────────────────────────────────────────────

func (c *defaultTieredCAL) DSAKeyGen(tier SecurityTier) ([]byte, []byte, error) {
	return DSAKeyGen(c.cfg.profileFor(tier))
}

func (c *defaultTieredCAL) DSASign(tier SecurityTier, secKey, message []byte) ([]byte, error) {
	return DSASign(c.cfg.profileFor(tier), secKey, message)
}

func (c *defaultTieredCAL) DSAVerify(tier SecurityTier, pubKey, message, sig []byte) bool {
	return DSAVerify(c.cfg.profileFor(tier), pubKey, message, sig)
}

func (c *defaultTieredCAL) DSAPublicFromSecret(tier SecurityTier, secKey []byte) ([]byte, error) {
	return DSAPublicFromSecret(c.cfg.profileFor(tier), secKey)
}

func (c *defaultTieredCAL) ValidateFields(tier SecurityTier, pubKey, sig []byte) error {
	return ValidateDSAFields(c.cfg.profileFor(tier), pubKey, sig)
}

// ── KEM ──────────────────────────────────────────────────────────────────────

func (c *defaultTieredCAL) KEMKeyGen() ([]byte, []byte, error) {
	return KEMKeyGen(c.cfg.kemProfile())
}

func (c *defaultTieredCAL) KEMEncapsulate(ek []byte) ([]byte, []byte, error) {
	return KEMEncapsulate(c.cfg.kemProfile(), ek)
}

func (c *defaultTieredCAL) KEMDecapsulate(dk, ct []byte) ([]byte, error) {
	return KEMDecapsulate(c.cfg.kemProfile(), dk, ct)
}

// ── Hybrid ───────────────────────────────────────────────────────────────────

func (c *defaultTieredCAL) HybridSign(ecdsaKey []byte, tier SecurityTier, mldsaKey, msg []byte) ([]byte, error) {
	return HybridSign(ecdsaKey, tier, mldsaKey, msg)
}

func (c *defaultTieredCAL) HybridVerify(ecdsaPub []byte, tier SecurityTier, mldsaPub, msg, sig []byte) bool {
	return HybridVerify(ecdsaPub, tier, mldsaPub, msg, sig)
}

// ── Utilities ─────────────────────────────────────────────────────────────────

func (c *defaultTieredCAL) PubkeyToAddress(pubKey []byte) common.Address {
	return PubkeyToAddress(pubKey)
}

func (c *defaultTieredCAL) ProfileFor(tier SecurityTier) DSAProfile {
	profile := c.cfg.profileFor(tier)
	p, ok := DSAProfiles[profile]
	if !ok {
		panic(fmt.Sprintf("pqc: ProfileFor: unknown profile %q", profile))
	}
	return p
}

func (c *defaultTieredCAL) KEMProfileInfo() KEMProfile {
	p, ok := KEMProfiles[c.cfg.kemProfile()]
	if !ok {
		panic(fmt.Sprintf("pqc: KEMProfileInfo: unknown profile %q", c.cfg.kemProfile()))
	}
	return p
}
